use std::io;
use std::path::PathBuf;
use std::ptr::null;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, ensure, Context, Result};
use sentinel_core::{KernelProcessEvent, ProcessContext};
use tokio::sync::mpsc;
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

const PROVIDER: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const PROCESS_KEYWORD: u64 = 0x10;
const PROCESS_START: u16 = 1;

pub async fn stream(tx: mpsc::Sender<KernelProcessEvent>) -> Result<()> {
    let control = Arc::new(Mutex::new(Reader::Pending));
    let _stop = StopReader(Arc::clone(&control));
    tokio::task::spawn_blocking(move || listen(tx, &control))
        .await
        .context("ETW consumer task failed")?
}

enum Reader {
    Pending,
    Active(PROCESSTRACE_HANDLE),
    Closed,
}

struct StopReader(Arc<Mutex<Reader>>);

impl Drop for StopReader {
    fn drop(&mut self) {
        close_reader(&self.0);
    }
}

fn close_reader(control: &Mutex<Reader>) {
    let mut reader = control
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Reader::Active(handle) = std::mem::replace(&mut *reader, Reader::Closed) {
        // SAFETY: The handle is exclusively owned by this state until closed.
        // ProcessTrace retains its callback context until it returns.
        unsafe { CloseTrace(handle) };
    }
}

#[repr(C)]
struct TraceProperties {
    properties: EVENT_TRACE_PROPERTIES,
    name: [u16; 96],
}

struct Session {
    handle: CONTROLTRACE_HANDLE,
    settings: Box<TraceProperties>,
}

impl Session {
    fn start() -> Result<Self> {
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let name = format!("SentinelProcess-{}-{unique}", std::process::id());
        let mut settings = Box::new(TraceProperties {
            properties: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 96],
        });
        for (unit, character) in settings.name.iter_mut().zip(name.encode_utf16()) {
            *unit = character;
        }
        let p = &mut settings.properties;
        p.Wnode.BufferSize = std::mem::size_of::<TraceProperties>() as u32;
        p.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.Wnode.ClientContext = 1;
        p.BufferSize = 4;
        p.MinimumBuffers = 4;
        p.MaximumBuffers = 32;
        p.FlushTimer = 1;
        p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;
        p.LoggerNameOffset = std::mem::offset_of!(TraceProperties, name) as u32;
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: The properties and terminated name are live, correctly aligned buffers.
        let result = unsafe { StartTraceW(&mut handle, settings.name.as_ptr(), p) };
        if result == ERROR_ACCESS_DENIED {
            bail!("ETW StartTraceW access denied. The process trace requires an elevated or authorized account");
        }
        win32(result, "StartTraceW")?;
        let session = Self { handle, settings };
        // SAFETY: The session is owned by this guard and the GUID is a provider identifier.
        let result = unsafe {
            EnableTraceEx2(
                session.handle,
                &PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                PROCESS_KEYWORD,
                0,
                3000,
                null(),
            )
        };
        win32(result, "EnableTraceEx2")?;
        Ok(session)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: StartTraceW created this session, and the owned properties remain live.
        unsafe {
            ControlTraceW(
                self.handle,
                null(),
                &mut self.settings.properties,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
    }
}

fn win32(result: u32, operation: &str) -> Result<()> {
    if result == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(result as i32))
            .with_context(|| format!("{operation} failed"))
    }
}

struct Callback {
    tx: mpsc::Sender<KernelProcessEvent>,
    lost_events: bool,
}

fn listen(tx: mpsc::Sender<KernelProcessEvent>, control: &Mutex<Reader>) -> Result<()> {
    let session = Session::start()?;
    let mut name = session.settings.name;
    let mut callback = Callback {
        tx,
        lost_events: false,
    };
    let mut log = EVENT_TRACE_LOGFILEW {
        LoggerName: name.as_mut_ptr(),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(on_event),
        },
        BufferCallback: Some(on_buffer),
        Context: (&mut callback as *mut Callback).cast(),
        ..Default::default()
    };
    // SAFETY: The logfile configuration, name, and callback context live through ProcessTrace.
    let handle = unsafe { OpenTraceW(&mut log) };
    if handle.Value == u64::MAX || handle.Value == usize::MAX as u64 {
        return Err(io::Error::last_os_error()).context("OpenTraceW failed");
    }
    {
        let mut reader = control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if matches!(*reader, Reader::Closed) {
            // SAFETY: No other thread owns this just-opened consumer.
            unsafe { CloseTrace(handle) };
            return Ok(());
        }
        *reader = Reader::Active(handle);
    }
    if callback.tx.try_send(KernelProcessEvent::Ready).is_err() {
        close_reader(control);
        return Ok(());
    }
    // SAFETY: The one-element handle array and callback context remain live until this call returns.
    let result = unsafe { ProcessTrace(&handle, 1, null(), null()) };
    close_reader(control);
    ensure!(
        !callback.lost_events,
        "ETW lost process events or overflowed its observation queue"
    );
    if callback.tx.is_closed() {
        return Ok(());
    }
    win32(result, "ProcessTrace")
}

unsafe extern "system" fn on_buffer(log: *mut EVENT_TRACE_LOGFILEW) -> u32 {
    // SAFETY: ETW supplies a live logfile context on the synchronous ProcessTrace thread.
    let Some(log) = (unsafe { log.as_ref() }) else {
        return 0;
    };
    let Some(callback) = (unsafe { log.Context.cast::<Callback>().as_mut() }) else {
        return 0;
    };
    callback.lost_events |= log.EventsLost != 0;
    u32::from(!callback.lost_events && !callback.tx.is_closed())
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW owns the record for the callback duration. ProcessTrace serializes callbacks.
    let Some(event) = (unsafe { record.as_ref() }) else {
        return;
    };
    let guid = event.EventHeader.ProviderId;
    if (guid.data1, guid.data2, guid.data3, guid.data4)
        != (
            PROVIDER.data1,
            PROVIDER.data2,
            PROVIDER.data3,
            PROVIDER.data4,
        )
        || event.EventHeader.EventDescriptor.Id != PROCESS_START
    {
        return;
    }
    let Some(callback) = (unsafe { event.UserContext.cast::<Callback>().as_mut() }) else {
        return;
    };
    if callback.lost_events || callback.tx.is_closed() {
        return;
    }

    let Some(pid) = integer(event, "ProcessID").filter(|&pid| pid != 0) else {
        return;
    };
    let ppid = integer(event, "ParentProcessID").filter(|&pid| pid != 0);
    let image = string(event, "ImageName").unwrap_or_default();
    let name = image
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_owned();
    let cmdline = string(event, "CommandLine").map_or_else(Vec::new, |command| arguments(&command));
    let exe_path = (!image.is_empty() && image.contains(['\\', '/'])).then(|| PathBuf::from(image));
    if let Err(mpsc::error::TrySendError::Full(_)) =
        callback.tx.try_send(KernelProcessEvent::Spawn {
            process: ProcessContext {
                pid,
                ppid,
                name,
                cmdline,
                exe_path,
                is_signed: None,
            },
            parent_name: None,
        })
    {
        callback.lost_events = true;
    }
}

fn property(event: &EVENT_RECORD, name: &str) -> Option<Vec<u8>> {
    let name: Vec<_> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let descriptor = PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    };
    let mut size = 0;
    // SAFETY: The record, UTF-16 name, and descriptor remain live for both TDH calls.
    if unsafe { TdhGetPropertySize(event, 0, null(), 1, &descriptor, &mut size) } != ERROR_SUCCESS
        || !(1..=65_536).contains(&size)
    {
        return None;
    }
    let mut value = vec![0; size as usize];
    (unsafe { TdhGetProperty(event, 0, null(), 1, &descriptor, size, value.as_mut_ptr()) }
        == ERROR_SUCCESS)
        .then_some(value)
}

fn integer(event: &EVENT_RECORD, name: &str) -> Option<u32> {
    Some(u32::from_le_bytes(property(event, name)?.try_into().ok()?))
}

fn string(event: &EVENT_RECORD, name: &str) -> Option<String> {
    let bytes = property(event, name)?;
    let wide: Vec<_> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .take_while(|&unit| unit != 0)
        .collect();
    Some(String::from_utf16_lossy(&wide))
}

fn arguments(command: &str) -> Vec<String> {
    if command.is_empty() {
        return Vec::new();
    }
    let wide: Vec<_> = command.encode_utf16().chain(std::iter::once(0)).collect();
    let mut count = 0;
    // SAFETY: CommandLineToArgvW returns an owned, count-sized array of terminated strings.
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
    if argv.is_null() {
        return Vec::new();
    }
    let mut args = Vec::new();
    // SAFETY: Windows initializes the returned array and strings. LocalFree releases it once.
    unsafe {
        for &argument in std::slice::from_raw_parts(argv, count.max(0) as usize) {
            let mut length = 0;
            while *argument.add(length) != 0 {
                length += 1;
            }
            args.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                argument, length,
            )));
        }
        LocalFree(argv.cast());
    }
    args
}
