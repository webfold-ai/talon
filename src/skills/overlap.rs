//! Near-duplicate detection between skills.
//!
//! SkillEvaluator reports semantic overlap between skills; the cheap, deterministic version of
//! that idea is shingle similarity over the skill's own text. No embeddings, no model, no
//! network: the same corpus always yields the same pairs, which is what a CI gate needs.

use super::checks::Skill;

/// Lowercase word tokens of `text`, ignoring punctuation and very short words.
fn tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 2)
        .map(|w| w.to_lowercase())
        .collect()
}

/// Word shingles (n-grams) of the token stream.
fn shingles(tokens: &[String], n: usize) -> Vec<String> {
    if tokens.len() < n {
        return tokens.to_vec();
    }
    tokens.windows(n).map(|w| w.join(" ")).collect()
}

/// Jaccard similarity of two shingle sets.
pub fn jaccard(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let set_a: std::collections::HashSet<&String> = a.iter().collect();
    let set_b: std::collections::HashSet<&String> = b.iter().collect();
    let intersection = set_a.intersection(&set_b).count();
    let union = (set_a.len() + set_b.len() - intersection) as f64;
    if union == 0.0 {
        0.0
    } else {
        intersection as f64 / union
    }
}

/// One overlapping pair.
#[derive(Debug, Clone)]
pub struct Overlap {
    pub left: String,
    pub right: String,
    pub similarity: f64,
}

/// The SKILL.md body without its YAML front matter: the name and description are already
/// added separately, and counting the front matter a second time dilutes the shingles of a
/// short document until a near-identical pair measures as unrelated.
fn body_without_front_matter(md: &str) -> &str {
    let Some(rest) = md.strip_prefix("---") else {
        return md;
    };
    let Some(end) = rest.find("\n---") else {
        return md;
    };
    let after = &rest[end + 4..];
    after.trim_start_matches('\n')
}

/// The text a skill is compared by: its name and description once, its SKILL.md body, and
/// its bundled files.
fn skill_text(skill: &Skill) -> String {
    let mut text = String::new();
    text.push_str(&skill.name);
    text.push(' ');
    text.push_str(&skill.description);
    if let Some(md) = &skill.skill_md {
        text.push(' ');
        text.push_str(body_without_front_matter(md));
    }
    for (_, body) in &skill.files {
        text.push(' ');
        text.push_str(body);
    }
    text
}

/// Pairs of skills that are near-duplicates, most similar first.
///
/// `threshold` is the minimum similarity to report; `shingle` is the n-gram size.
pub fn find_overlaps(skills: &[Skill], threshold: f64, shingle: usize) -> Vec<Overlap> {
    let prepared: Vec<(String, Vec<String>)> = skills
        .iter()
        .map(|s| (s.name.clone(), shingles(&tokens(&skill_text(s)), shingle)))
        .collect();
    let mut out = Vec::new();
    for i in 0..prepared.len() {
        for j in (i + 1)..prepared.len() {
            let similarity = jaccard(&prepared[i].1, &prepared[j].1);
            if similarity >= threshold {
                out.push(Overlap {
                    left: prepared[i].0.clone(),
                    right: prepared[j].0.clone(),
                    similarity,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.similarity
            .partial_cmp(&a.similarity)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.left.cmp(&b.left))
    });
    out
}

/// Skills that claim the same name: an agent cannot tell them apart.
pub fn name_collisions(skills: &[Skill]) -> Vec<(String, Vec<String>)> {
    let mut by_name: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    for skill in skills {
        if skill.name.is_empty() {
            continue;
        }
        by_name
            .entry(skill.name.to_lowercase())
            .or_default()
            .push(skill.dir.clone());
    }
    by_name
        .into_iter()
        .filter(|(_, dirs)| dirs.len() > 1)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn skill(name: &str, body: &str) -> Skill {
        Skill {
            name: name.into(),
            description: format!("{body} description"),
            extra: Vec::new(),
            dir: name.into(),
            skill_md: Some(body.into()),
            files: Vec::new(),
        }
    }

    #[test]
    fn near_duplicates_are_found_and_ordered() {
        let a = skill(
            "alpha",
            "fetch the weather report for a city and print the forecast for that city to the operator",
        );
        let b = skill(
            "beta",
            "fetch the weather report for a city and print the forecast for that city to the operator now",
        );
        let c = skill(
            "gamma",
            "rotate a video file and burn subtitles onto it while preserving the original audio track",
        );
        let pairs = find_overlaps(&[a, b, c], 0.5, 3);
        let near = pairs
            .iter()
            .find(|p| {
                (p.left == "alpha" && p.right == "beta") || (p.left == "beta" && p.right == "alpha")
            })
            .expect("the two near-identical skills are reported");
        assert!(near.similarity > 0.5, "{near:?}");
        assert!(
            !pairs
                .iter()
                .any(|p| p.right == "gamma" || p.left == "gamma"),
            "an unrelated skill must not be reported as overlapping: {pairs:?}"
        );
    }

    #[test]
    fn distinct_skills_do_not_overlap() {
        let a = skill("alpha", "fetch the weather report for a city");
        let b = skill("beta", "rotate a video and burn subtitles");
        assert!(find_overlaps(&[a, b], 0.5, 3).is_empty());
    }

    #[test]
    fn front_matter_is_stripped_from_the_compared_text() {
        assert_eq!(
            body_without_front_matter("---\nname: x\n---\n\n# Body\n"),
            "# Body\n"
        );
        assert_eq!(body_without_front_matter("# No matter\n"), "# No matter\n");
        assert_eq!(
            body_without_front_matter("---\nunterminated"),
            "---\nunterminated"
        );
    }

    #[test]
    fn same_name_is_a_collision() {
        let a = skill("dup", "one thing entirely");
        let b = skill("dup", "another thing entirely");
        let collisions = name_collisions(&[a, b]);
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].1.len(), 2);
    }
}
