use std::{collections::HashSet, env, error::Error, fmt, sync::Arc};

pub type SharedState = Arc<AppState>;

const MIN_KEY_LEN: usize = 16;

pub struct AppState {
    pub api_keys: HashSet<String>,
}

#[derive(Debug)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid configuration: {}", self.0)
    }
}

impl Error for ConfigError {}

impl AppState {
    pub fn new(api_keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            api_keys: api_keys.into_iter().collect(),
        }
    }

    /// Reads the comma separated key list from `LOGPIPE_API_KEYS`.
    pub fn from_env() -> Result<Self, ConfigError> {
        let raw = env::var("LOGPIPE_API_KEYS")
            .map_err(|_| ConfigError("LOGPIPE_API_KEYS is not set".to_owned()))?;

        let keys: Vec<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .map(str::to_owned)
            .collect();

        if keys.is_empty() {
            return Err(ConfigError("LOGPIPE_API_KEYS has no keys".to_owned()));
        }
        if keys.iter().any(|key| key.len() < MIN_KEY_LEN) {
            return Err(ConfigError(format!(
                "every api key must be at least {MIN_KEY_LEN} characters"
            )));
        }
        Ok(Self::new(keys))
    }
}
