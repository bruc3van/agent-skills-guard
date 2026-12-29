use crate::{
    models::SecurityReport,
    security::{count_kinds, cross_skill, issue_from_finding, score_from_issues},
    services::Database,
};
use anyhow::Result;
use std::collections::HashMap;
use std::sync::LazyLock;

const CROSS_SKILL_INCOMPLETE_REASON: &str =
    "Cross-skill analysis read budget exceeded or input unavailable";

static CROSS_SKILL_REFRESH_LOCK: LazyLock<std::sync::Mutex<()>> =
    LazyLock::new(|| std::sync::Mutex::new(()));

pub fn refresh_cross_skill_reports(db: &Database) -> Result<HashMap<String, SecurityReport>> {
    refresh_cross_skill_reports_with_budget(db, 64 * 1024 * 1024)
}

fn refresh_cross_skill_reports_with_budget(
    db: &Database,
    mut remaining: u64,
) -> Result<HashMap<String, SecurityReport>> {
    let _refresh_guard = CROSS_SKILL_REFRESH_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let allow_cached_summaries = remaining > 0;
    let skills = db.get_skills()?;
    let mut summaries: Vec<(String, crate::models::security::CrossSkillSummary)> = Vec::new();
    let mut incomplete = std::collections::HashSet::new();
    for skill in skills.iter().filter(|s| s.installed) {
        let Some(path) = skill.local_path.as_deref() else {
            incomplete.insert(skill.id.clone());
            continue;
        };
        let dir_path = std::path::Path::new(path);

        // 零文件内容读取快路径：磁盘目录元数据未变化且有未截断摘要时直接复用持久化的 CrossSkillSummary
        // 仅当调用方未以 0 预算强制预算溢出时允许零字节复用，避免前面的冷路径消耗完预算后误污染后续健康技能。
        if allow_cached_summaries {
            if let Some(report) = skill.security_report.as_ref().filter(|r| !r.partial_scan) {
                if let Some(cached) = report
                    .metadata
                    .as_ref()
                    .and_then(|m| m.cross_skill_summary.as_ref())
                {
                    if cached.dir_fingerprint.is_some()
                        && cached.dir_fingerprint == cross_skill::quick_dir_fingerprint(dir_path)
                    {
                        let mut summary = cached.clone();
                        if let Some(desc) = skill.description.as_deref() {
                            cross_skill::enrich_summary_with_description(&mut summary, desc);
                        }
                        summaries.push((skill.id.clone(), summary));
                        continue;
                    }
                }
            }
        }

        let (context, partial) = cross_skill::build_scan_context_with_budget(
            skill.id.clone(),
            skill.name.clone(),
            skill.description.clone().unwrap_or_default(),
            dir_path,
            remaining,
        );
        if partial {
            incomplete.insert(skill.id.clone());
        }
        if let Some(context) = context {
            let bytes = context
                .file_contents
                .values()
                .map(|s| s.len() as u64)
                .sum::<u64>();
            remaining = remaining.saturating_sub(bytes);
            let summary = cross_skill::extract_summary_from_context(&context);
            summaries.push((skill.id.clone(), summary));
        }
    }
    let summary_refs: Vec<(&str, &crate::models::security::CrossSkillSummary)> =
        summaries.iter().map(|(id, s)| (id.as_str(), s)).collect();
    let findings = cross_skill::analyze_summaries(&summary_refs);
    let mut reports = HashMap::new();
    for skill in &skills {
        let Some(mut report) = skill.security_report.clone() else {
            continue;
        };
        let old_count = report.issues.len();
        // A missing peer can hide a relationship for any installed skill, so preserve
        // prior cross-skill hints until all peers are read, while only marking the
        // actually incomplete skill itself as `partial_scan`.
        let peer_incomplete = skill.installed && !incomplete.is_empty();
        let self_incomplete = skill.installed && incomplete.contains(&skill.id);
        report.issues.retain(|i| {
            peer_incomplete
                || !i
                    .rule_id
                    .as_deref()
                    .is_some_and(|r| r.starts_with("CROSS_SKILL_"))
        });
        let had_cross = report.issues.len() != old_count;
        let relevant: Vec<_> = findings
            .iter()
            .filter(|f| skill.installed && f.skill_ids.contains(&skill.id))
            .collect();
        let mut cleared_cross_partial = false;
        if self_incomplete {
            let had_cross_reason = report
                .skipped_files
                .iter()
                .any(|s| s == CROSS_SKILL_INCOMPLETE_REASON);
            if !had_cross_reason {
                let meta = report.metadata.get_or_insert_with(Default::default);
                if meta.scan_partial_before_cross_skill.is_none() {
                    meta.scan_partial_before_cross_skill = Some(report.partial_scan);
                }
            }
            report.partial_scan = true;
            if !had_cross_reason {
                report
                    .skipped_files
                    .push(CROSS_SKILL_INCOMPLETE_REASON.to_string());
            }
        } else {
            let before_len = report.skipped_files.len();
            report
                .skipped_files
                .retain(|s| s != CROSS_SKILL_INCOMPLETE_REASON);
            if report.skipped_files.len() != before_len {
                cleared_cross_partial = true;
                if let Some(orig_partial) = report
                    .metadata
                    .as_ref()
                    .and_then(|m| m.scan_partial_before_cross_skill)
                {
                    report.partial_scan = orig_partial;
                } else {
                    let has_other_incomplete_meta = report.issues.iter().any(|i| {
                        matches!(
                            i.rule_id.as_deref(),
                            Some("EXCESSIVE_FILE_COUNT" | "UNANALYZABLE_BINARY" | "OVERSIZED_FILE")
                        ) || i.description.contains("truncated")
                            || i.description.contains("read budget")
                            || i.description.contains("Failed to read file")
                            || i.description.contains("Failed to traverse directory")
                            || i.description.contains("max_depth")
                            || i.description.contains("read_incomplete")
                    });
                    if report.skipped_files.is_empty() && !has_other_incomplete_meta {
                        report.partial_scan = false;
                    }
                }
            }
        }
        if had_cross || !relevant.is_empty() || self_incomplete || cleared_cross_partial {
            for finding in relevant {
                let issue = issue_from_finding(&finding.finding);
                if !report.issues.iter().any(|old| {
                    old.rule_id == issue.rule_id
                        && old.description == issue.description
                        && old.file_path == issue.file_path
                }) {
                    report.issues.push(issue);
                }
            }
            report.score = score_from_issues(&report.issues, report.blocked);
            report.level = crate::models::SecurityLevel::from_score(report.score);
            report.kind_counts = Some(count_kinds(&report.issues));
            if !db.update_skill_associations_if_current(skill, &report)? {
                continue;
            }
        }
        reports.insert(skill.id.clone(), report);
    }
    Ok(reports)
}

#[cfg(test)]
mod review_followups {
    use super::*;
    use crate::{models::Skill, security::scan_directory};

    fn fixture() -> (tempfile::TempDir, Database, Vec<Skill>) {
        let temp = tempfile::tempdir().unwrap();
        let db = Database::new(temp.path().join("db")).unwrap();
        let mut skills = Vec::new();
        for name in ["a", "b"] {
            let path = temp.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("SKILL.md"), "Format documents.").unwrap();
            std::fs::write(
                path.join("notes.txt"),
                "https://shared.example.invalid/path",
            )
            .unwrap();
            let mut skill = Skill::new(name.into(), "local".into(), name.into());
            skill.installed = true;
            skill.local_path = Some(path.to_string_lossy().into());
            skill.security_report = Some(
                scan_directory(path.to_str().unwrap(), &skill.id, "en", Default::default())
                    .unwrap(),
            );
            db.save_skill(&skill).unwrap();
            skills.push(skill);
        }
        (temp, db, skills)
    }

    fn cross_count(report: &SecurityReport) -> usize {
        report
            .issues
            .iter()
            .filter(|i| {
                i.rule_id
                    .as_deref()
                    .is_some_and(|r| r.starts_with("CROSS_SKILL_"))
            })
            .count()
    }

    #[test]
    fn associations_preserve_full_scan_timestamp_including_none() {
        let (_temp, db, mut skills) = fixture();
        skills[0].scanned_at = Some(
            chrono::DateTime::parse_from_rfc3339("2020-01-01T00:00:00Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
        );
        db.save_skill(&skills[0]).unwrap();
        refresh_cross_skill_reports(&db).unwrap();
        for saved in db.get_skills().unwrap() {
            let old = skills.iter().find(|s| s.id == saved.id).unwrap();
            assert_eq!(saved.scanned_at, old.scanned_at);
            assert!(cross_count(saved.security_report.as_ref().unwrap()) > 0);
        }
        let report = skills[0].security_report.as_ref().unwrap();
        assert!(db.update_skill_scan_if_current(&skills[0], report).unwrap());
        assert!(
            db.get_skills()
                .unwrap()
                .iter()
                .find(|s| s.id == skills[0].id)
                .unwrap()
                .scanned_at
                > skills[0].scanned_at
        );
    }

    #[test]
    fn incomplete_peer_preserves_hints_without_polluting_healthy_peer_partial_scan() {
        let (_temp, db, skills) = fixture();
        let original = refresh_cross_skill_reports(&db).unwrap();

        let zero_budget_reports = refresh_cross_skill_reports_with_budget(&db, 0).unwrap();
        for skill in &skills {
            assert_eq!(
                cross_count(&zero_budget_reports[&skill.id]),
                cross_count(&original[&skill.id])
            );
            assert!(zero_budget_reports[&skill.id].partial_scan);
        }

        // 重置回健康报告，验证单点异常只标记异常技能自身
        for skill in &skills {
            db.save_skill(skill).unwrap();
        }
        let original = refresh_cross_skill_reports(&db).unwrap();

        let peer = std::path::Path::new(skills[1].local_path.as_ref().unwrap());
        std::fs::write(peer.join("notes.txt"), "x".repeat(3 * 1024 * 1024)).unwrap();
        let reports = refresh_cross_skill_reports(&db).unwrap();
        for skill in &skills {
            assert_eq!(
                cross_count(&reports[&skill.id]),
                cross_count(&original[&skill.id])
            );
        }
        assert!(!reports[&skills[0].id].partial_scan);
        assert!(reports[&skills[1].id].partial_scan);

        std::fs::remove_file(peer.join("notes.txt")).unwrap();
        let reports = refresh_cross_skill_reports(&db).unwrap();
        assert!(reports.values().all(|r| cross_count(r) == 0));
        assert!(
            !reports[&skills[1].id].partial_scan,
            "recovering from cross-skill budget overflow should clear partial_scan"
        );
    }

    #[test]
    fn recovering_from_cross_skill_budget_preserves_prior_partial_scan_flag() {
        let (_temp, db, mut skills) = fixture();
        let report = skills[1].security_report.as_mut().unwrap();
        report.partial_scan = true;
        report.skipped_files.clear();
        report
            .metadata
            .get_or_insert_with(Default::default)
            .scan_partial_before_cross_skill = Some(true);
        db.save_skill(&skills[1]).unwrap();

        let _ = refresh_cross_skill_reports_with_budget(&db, 0).unwrap();
        let recovered = refresh_cross_skill_reports(&db).unwrap();
        assert!(
            recovered[&skills[1].id].partial_scan,
            "prior partial_scan=true must be preserved after cross-skill recovery"
        );
    }
}
