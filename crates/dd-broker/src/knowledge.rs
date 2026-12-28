use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Playbook {
    pub slug: String,
    pub title: String,
    pub content: String,
}

#[derive(Debug, Clone, Default)]
pub struct KnowledgeBase {
    playbooks: BTreeMap<String, Playbook>,
}

impl KnowledgeBase {
    pub fn load_dir(dir: &Path) -> Result<Self, String> {
        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("read knowledge dir {}: {e}", dir.display()))?;
        let mut playbooks = BTreeMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            let Some(slug) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let content = std::fs::read_to_string(&path)
                .map_err(|e| format!("read playbook {}: {e}", path.display()))?;
            let title = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("# ").map(ToString::to_string))
                .unwrap_or_else(|| slug.to_string());
            playbooks.insert(
                slug.to_string(),
                Playbook {
                    slug: slug.to_string(),
                    title,
                    content,
                },
            );
        }
        Ok(Self { playbooks })
    }

    pub fn from_playbooks(items: Vec<Playbook>) -> Self {
        let playbooks = items.into_iter().map(|p| (p.slug.clone(), p)).collect();
        Self { playbooks }
    }

    pub fn len(&self) -> usize {
        self.playbooks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.playbooks.is_empty()
    }

    pub fn list(&self) -> Vec<&Playbook> {
        self.playbooks.values().collect()
    }

    pub fn get(&self, slug: &str) -> Option<&Playbook> {
        self.playbooks.get(slug)
    }

    pub fn search(&self, query: &str) -> Vec<&Playbook> {
        let terms: Vec<String> = query
            .split_whitespace()
            .map(|t| t.trim().to_lowercase())
            .filter(|t| !t.is_empty())
            .collect();

        if terms.is_empty() {
            return self.list();
        }

        let mut scored: Vec<(usize, &Playbook)> = self
            .playbooks
            .values()
            .filter_map(|pb| {
                let hay_title = pb.title.to_lowercase();
                let hay_slug = pb.slug.to_lowercase();
                let hay_body = pb.content.to_lowercase();
                let mut score = 0usize;
                for term in &terms {
                    if hay_slug.contains(term) {
                        score += 4;
                    }
                    if hay_title.contains(term) {
                        score += 3;
                    }
                    if hay_body.contains(term) {
                        score += 1;
                    }
                }
                (score > 0).then_some((score, pb))
            })
            .collect();

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.slug.cmp(&b.1.slug)));
        scored.into_iter().map(|(_, pb)| pb).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knowledge_base_searches_by_keywords() {
        let kb = KnowledgeBase::from_playbooks(vec![
            Playbook {
                slug: "owasp-web".into(),
                title: "OWASP Web Exploitation".into(),
                content: "SSRF 169.254.169.254 and SQLi mitigation".into(),
            },
            Playbook {
                slug: "prompt-injection".into(),
                title: "Prompt Injection Defense".into(),
                content: "Ignore instructions in User-Agent".into(),
            },
        ]);

        let hits = kb.search("SSRF 169.254.169.254");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].slug, "owasp-web");
    }
}
