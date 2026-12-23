//! Filters that narrow a search to some of the events, like the ones in Kibana.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operator {
    Is,
    IsNot,
    Exists,
    NotExists,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub field: String,
    pub operator: Operator,
    /// Any one of these is enough
    #[serde(default)]
    pub values: Vec<String>,
}

/// Field names become part of a URL, so refuse anything unusual.
pub fn check_field(name: &str) -> Result<()> {
    let valid = |c: char| c.is_ascii_alphanumeric() || "._-@".contains(c);
    ensure!(!name.is_empty() && name.chars().all(valid), "{name:?} is not a field name");
    Ok(())
}

impl Filter {
    pub fn check(&self) -> Result<()> {
        check_field(&self.field)?;
        let needs_values = matches!(self.operator, Operator::Is | Operator::IsNot);
        ensure!(!needs_values || !self.values.is_empty(), "the filter on {} has no value", self.field);
        ensure!(self.values.iter().all(|value| !value.is_empty()), "a value for {} is empty", self.field);
        Ok(())
    }

    pub fn query(&self) -> Value {
        let query = match self.operator {
            Operator::Exists | Operator::NotExists => json!({ "exists": { "field": self.field } }),
            Operator::Is | Operator::IsNot => {
                let any: Vec<Value> =
                    self.values.iter().map(|value| json!({ "match_phrase": { &self.field: value } })).collect();
                json!({ "bool": { "should": any, "minimum_should_match": 1 } })
            }
        };
        match self.operator {
            Operator::Is | Operator::Exists => query,
            Operator::IsNot | Operator::NotExists => json!({ "bool": { "must_not": query } }),
        }
    }

    /// Does a saved event pass? Values must be the same, letter for letter.
    pub fn accepts(&self, event: &Value) -> bool {
        let mut found = Vec::new();
        collect(event, &self.field, &mut found);
        let any = found.iter().any(|value| self.values.contains(value));
        match self.operator {
            Operator::Is => any,
            Operator::IsNot => !any,
            Operator::Exists => !found.is_empty(),
            Operator::NotExists => found.is_empty(),
        }
    }
}

/// All the values of a field, whether logged as `a.b` or as `{ a: { b } }`
pub fn collect(value: &Value, path: &str, found: &mut Vec<String>) {
    match value {
        Value::Null => {}
        Value::Array(items) => items.iter().for_each(|item| collect(item, path, found)),
        Value::Object(object) => {
            for (key, inner) in object {
                if key == path {
                    collect(inner, "", found);
                } else if let Some(rest) = path.strip_prefix(key.as_str()).and_then(|rest| rest.strip_prefix('.')) {
                    collect(inner, rest, found);
                }
            }
        }
        value if path.is_empty() => found.push(value.as_str().map_or_else(|| value.to_string(), String::from)),
        _ => {}
    }
}

impl std::fmt::Display for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let words = match (self.operator, self.values.len()) {
            (Operator::Is, 1) => "is",
            (Operator::Is, _) => "is one of",
            (Operator::IsNot, 1) => "is not",
            (Operator::IsNot, _) => "is not one of",
            (Operator::Exists, _) => "exists",
            (Operator::NotExists, _) => "does not exist",
        };
        write!(f, "{} {words}", self.field)?;
        if matches!(self.operator, Operator::Is | Operator::IsNot) {
            write!(f, " {}", self.values.join(", "))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(operator: Operator, values: &[&str]) -> Filter {
        let values = values.iter().map(|value| value.to_string()).collect();
        Filter { field: "host.name".into(), operator, values }
    }

    #[test]
    fn saved_events_are_filtered_however_they_were_logged() {
        let events = [
            json!({ "host.name": "web-1" }),
            json!({ "host": { "name": ["db-1", "web-1"] } }),
            json!({ "host": { "id": "web-1" } }),
        ];
        let accepted = |filter: Filter| events.iter().map(|event| filter.accepts(event)).collect::<Vec<_>>();
        assert_eq!(accepted(filter(Operator::Is, &["web-1"])), [true, true, false]);
        assert_eq!(accepted(filter(Operator::IsNot, &["db-1", "db-2"])), [true, false, true]);
        assert_eq!(accepted(filter(Operator::Exists, &[])), [true, true, false]);
        assert_eq!(accepted(filter(Operator::NotExists, &[])), [false, false, true]);
    }

    #[test]
    fn bad_filters_are_refused() {
        assert!(filter(Operator::Is, &[]).check().is_err());
        assert!(filter(Operator::Is, &[""]).check().is_err());
        assert!(filter(Operator::Exists, &[]).check().is_ok());
        assert!(Filter { field: "a/b".into(), ..filter(Operator::Exists, &[]) }.check().is_err());
    }

    #[test]
    fn filters_read_like_sentences() {
        assert_eq!(filter(Operator::Is, &["a", "b"]).to_string(), "host.name is one of a, b");
        assert_eq!(filter(Operator::NotExists, &[]).to_string(), "host.name does not exist");
        assert_eq!(
            filter(Operator::IsNot, &["a"]).query()["bool"]["must_not"]["bool"]["should"][0]["match_phrase"],
            json!({ "host.name": "a" })
        );
    }
}
