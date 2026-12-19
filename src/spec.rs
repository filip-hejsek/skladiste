//! Build specs: what goes into an image before a step of code runs in
//! it, as the input of that code.
//!
//! A build spec is an object ([`crate::object`]) with the ids of the
//! packages in the order they are installed, the version of the way skl
//! runs the code ([`BuildSpec::runner`]) and, when the packages don't
//! determine the code, the code itself ([`BuildSpec::code`]). The client
//! keeps the synthetic package that running the code made for a spec
//! ([`State::synthetic`](crate::state::State::synthetic)), so building the
//! same list again gives the same image without running the code again.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::Hash;
use crate::object::{Index, Object, Ref, Refs};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSpec {
    /// Package ids, in the order they are installed.
    pub packages: Vec<Hash>,
    /// The name for the way the code runs (e.g. `arch 1`), changed
    /// whenever its environment or order changes, so that earlier results
    /// aren't reused.
    pub runner: String,
    /// The code, if the packages don't determine it, such as the command
    /// of an image spec's `run`. Package code (`arch 1`) has none.
    pub code: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    packages: Vec<Index>,
    runner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

impl BuildSpec {
    /// The spec as an object: its references and body.
    pub fn to_object(&self) -> Result<(Refs, Value)> {
        let mut refs = Refs::new();
        let packages = self
            .packages
            .iter()
            .map(|id| refs.add(Ref::Object(*id)))
            .collect();
        let body = serde_json::to_value(Stored {
            packages,
            runner: self.runner.clone(),
            code: self.code.clone(),
        })?;
        Ok((refs, body))
    }

    /// The spec in `obj`.
    pub fn from_object(obj: &Object) -> Result<BuildSpec> {
        let stored: Stored =
            serde_json::from_value(obj.body.clone()).context("parsing the build spec")?;
        let packages = stored
            .packages
            .into_iter()
            .map(|i| obj.object(i))
            .collect::<Result<_>>()?;
        Ok(BuildSpec {
            packages,
            runner: stored.runner,
            code: stored.code,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let id = |s: &str| Hash::from(blake3::hash(s.as_bytes()));
        for code in [None, Some("true".to_owned())] {
            let spec = BuildSpec {
                packages: vec![id("a"), id("b"), id("a")],
                runner: "test 1".into(),
                code,
            };
            let (refs, body) = spec.to_object().unwrap();
            let data = crate::object::encode(refs.as_slice(), &body).unwrap();
            let obj = crate::object::decode(&data).unwrap();
            assert_eq!(obj.refs, [Ref::Object(id("a")), Ref::Object(id("b"))]);
            assert_eq!(BuildSpec::from_object(&obj).unwrap(), spec);
        }
    }

    /// Specs without code keep the body they had before `code` existed,
    /// so their ids, which name the synthetic cache's entries, stay.
    #[test]
    fn no_code_isnt_written() {
        let spec = BuildSpec {
            packages: vec![],
            runner: "arch 1".into(),
            code: None,
        };
        let (_, body) = spec.to_object().unwrap();
        assert_eq!(
            body,
            serde_json::json!({"packages": [], "runner": "arch 1"})
        );
    }
}
