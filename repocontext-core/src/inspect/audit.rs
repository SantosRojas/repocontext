use std::collections::BTreeMap;

use crate::{AuditReport, PackConfig, PackOverrides, Result};

use super::{ConfigInput, PreparedRepository, prepare_repository};

pub fn audit_repository(
    source: &str,
    revision: Option<String>,
    mut config: PackConfig,
) -> Result<AuditReport> {
    config.include_tree = false;
    // A very large explicit budget prevents a repository config from silently truncating audits.
    config.max_tokens = Some(usize::MAX);
    let prepared = prepare_repository(source, revision, ConfigInput::Direct(config))?;
    Ok(build_audit_report(prepared))
}

pub fn audit_repository_with_overrides(
    source: &str,
    revision: Option<String>,
    mut overrides: PackOverrides,
) -> Result<AuditReport> {
    overrides.include_tree = Some(false);
    overrides.max_tokens = Some(usize::MAX);
    let prepared = prepare_repository(source, revision, ConfigInput::Overrides(overrides))?;
    Ok(build_audit_report(prepared))
}

fn build_audit_report(prepared: PreparedRepository) -> AuditReport {
    let mut languages: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for file in &prepared.report.files {
        let entry = languages.entry(file.language.clone()).or_default();
        entry.0 += 1;
        entry.1 += file.tokens;
    }
    let by_language = languages
        .into_iter()
        .map(|(name, (count, tokens))| (name, count, tokens))
        .collect();
    AuditReport {
        repository: prepared.metadata,
        totals: prepared.report,
        by_language,
    }
}
