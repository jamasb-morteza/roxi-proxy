use crate::{PROTOCOL_VERSION, dto::RemoteErrorCode};

pub fn negotiate_version(min: u16, max: u16) -> Result<u16, RemoteErrorCode> {
    if min == 0 || min > max {
        return Err(RemoteErrorCode::InvalidRequest);
    }
    if (min..=max).contains(&PROTOCOL_VERSION) {
        Ok(PROTOCOL_VERSION)
    } else {
        Err(RemoteErrorCode::IncompatibleVersion)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selects_supported_version() {
        assert_eq!(negotiate_version(1, 4), Ok(1));
    }
    #[test]
    fn rejects_invalid_and_incompatible_ranges() {
        assert_eq!(
            negotiate_version(2, 1),
            Err(RemoteErrorCode::InvalidRequest)
        );
        assert_eq!(
            negotiate_version(0, 1),
            Err(RemoteErrorCode::InvalidRequest)
        );
        assert_eq!(
            negotiate_version(2, 4),
            Err(RemoteErrorCode::IncompatibleVersion)
        );
    }
}
