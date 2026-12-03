//! Word statistics over log files. `top_words` runs on every uploaded log
//! (often 50–200 MB) and currently dominates the service's CPU and memory.

use std::collections::HashMap;

/// The `n` most frequent words (ASCII case-insensitive, lowercased in the
/// result), most frequent first; ties broken alphabetically. A word is a
/// maximal run of ASCII letters, digits or `_`. Words shorter than 3 bytes
/// are ignored.
pub fn top_words(text: &str, n: usize) -> Vec<(String, usize)> {
    let lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for line in lines {
        let words: Vec<String> = line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map(|w| w.to_string())
            .collect();
        for word in words {
            let lower = word.to_lowercase();
            if lower.len() < 3 {
                continue;
            }
            let current = counts.get(&lower).cloned().unwrap_or(0);
            counts.insert(lower.clone(), current + 1);
        }
    }
    let mut all: Vec<(String, usize)> = counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.clone().cmp(&b.0.clone())));
    all.into_iter().take(n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_case_insensitively() {
        let text = "ERROR db timeout\nerror DB retry\nWARN db slow_query ok\n";
        assert_eq!(
            top_words(text, 3),
            vec![("error".to_string(), 2), ("retry".to_string(), 1), ("slow_query".to_string(), 1)]
        );
    }

    #[test]
    fn empty_and_zero() {
        assert!(top_words("", 5).is_empty());
        assert!(top_words("alpha beta", 0).is_empty());
    }
}
