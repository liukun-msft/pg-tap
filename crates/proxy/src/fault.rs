use std::str::FromStr;
use std::time::Duration;

use bytes::BytesMut;
use pgwire_codec::{encode_backend_message, BackendMessage, ErrorFields, TransactionStatus};
use rand::Rng;

/// Fixed or random range delay specification in milliseconds (`50` or `20..120` or `20-120`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelaySpec {
    pub min_ms: u64,
    pub max_ms: u64,
}

impl DelaySpec {
    pub fn fixed(ms: u64) -> Self {
        Self {
            min_ms: ms,
            max_ms: ms,
        }
    }

    pub fn range(min_ms: u64, max_ms: u64) -> Self {
        Self {
            min_ms: min_ms.min(max_ms),
            max_ms: min_ms.max(max_ms),
        }
    }

    pub fn sample(&self) -> Duration {
        if self.min_ms == self.max_ms {
            Duration::from_millis(self.min_ms)
        } else {
            let ms = rand::thread_rng().gen_range(self.min_ms..=self.max_ms);
            Duration::from_millis(ms)
        }
    }
}

impl FromStr for DelaySpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if let Some((a, b)) = trimmed.split_once("..").or_else(|| trimmed.split_once('-')) {
            let min_ms = a
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid min delay '{a}'"))?;
            let max_ms = b
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid max delay '{b}'"))?;
            Ok(Self::range(min_ms, max_ms))
        } else {
            let ms = trimmed
                .parse::<u64>()
                .map_err(|_| format!("invalid delay '{trimmed}' (expected e.g. 50 or 20..120)"))?;
            Ok(Self::fixed(ms))
        }
    }
}

/// Fault injection policy applied transparently on the proxy data path.
#[derive(Debug, Clone)]
pub struct FaultConfig {
    pub delay: Option<DelaySpec>,
    pub error_rate: f64,
    pub error_code: String,
    pub error_message: String,
}

impl Default for FaultConfig {
    fn default() -> Self {
        Self {
            delay: None,
            error_rate: 0.0,
            error_code: "40001".into(),
            error_message: "could not serialize access due to pg-tap injected fault".into(),
        }
    }
}

impl FaultConfig {
    pub fn is_enabled(&self) -> bool {
        self.delay.is_some() || self.error_rate > 0.0
    }

    pub fn should_inject_error(&self) -> bool {
        if self.error_rate <= 0.0 {
            return false;
        }
        if self.error_rate >= 1.0 {
            return true;
        }
        rand::thread_rng().gen::<f64>() < self.error_rate
    }

    /// Encode a standard PostgreSQL `ErrorResponse` + `ReadyForQuery` wire sequence.
    pub fn build_error_response_bytes(&self, tx_status: TransactionStatus) -> BytesMut {
        let mut out = BytesMut::with_capacity(128);
        let fields = ErrorFields::new("ERROR", &self.error_code, &self.error_message)
            .with_detail("injected by pg-tap fault injector");
        encode_backend_message(&BackendMessage::ErrorResponse(fields), &mut out);
        encode_backend_message(&BackendMessage::ReadyForQuery(tx_status), &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixed_and_range_delays() {
        assert_eq!("75".parse::<DelaySpec>().unwrap(), DelaySpec::fixed(75));
        assert_eq!(
            "20..120".parse::<DelaySpec>().unwrap(),
            DelaySpec::range(20, 120)
        );
        assert_eq!(
            "50-10".parse::<DelaySpec>().unwrap(),
            DelaySpec::range(10, 50)
        );
        assert!("abc".parse::<DelaySpec>().is_err());
    }
}
