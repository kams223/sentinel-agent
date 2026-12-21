/// Advertises the unsupported Endpoint Security backend without starting a client.
///
/// The Endpoint Security subscription will live in an Apple-entitled build.
/// Stock builds fall back before invoking any Endpoint Security API.
pub fn unavailable_reason() -> &'static str {
    "Endpoint Security is unavailable in this build. A signed client requires Apple's Endpoint Security entitlement."
}
