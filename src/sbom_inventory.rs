//! Offline artifact inventory import. No filesystem traversal, network access,
//! secret extraction, advisory matching or policy decision. Preserve source
//! evidence without treating a missing version/license as a clean result.
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;

pub const MAX_SBOM_BYTES: usize = 4_000_000;
const MAX_COMPONENTS: usize = 20_000;
const MAX_DEPTH: usize = 24;
const MAX_FIELD: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LicenseEvidence {
    pub source: String,
    pub kind: String,
    /// Raw ID, name or expression. NONE and NOASSERTION are kept distinct.
    pub value: String,
    pub acknowledgement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HashEvidence {
    pub algorithm: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PropertyEvidence {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InventoryComponent {
    pub reference: Option<String>,
    pub parent_reference: Option<String>,
    /// JSON pointer into exact input bytes; not a stable identity across SBOMs.
    pub source_pointer: String,
    pub kind: Option<String>,
    pub group: Option<String>,
    pub name: String,
    pub version: Option<String>,
    /// Opaque source evidence, NOT a validated or canonical package identity.
    pub purls: Vec<String>,
    pub licenses: Vec<LicenseEvidence>,
    pub hashes: Vec<HashEvidence>,
    pub trivy_properties: Vec<PropertyEvidence>,
    pub is_subject: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inventory {
    pub format: &'static str,
    pub spec_version: String,
    /// Digest identifies exact supplied SBOM bytes; not an attestation signature.
    pub input_sha256: String,
    pub components: Vec<InventoryComponent>,
}

/// Reject duplicate fields before evidence interpretation; default Value
/// deserialization overwrites earlier duplicate object keys.
struct UniqueValue(Value);
impl<'de> serde::Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}
struct UniqueVisitor;
impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
    type Value = UniqueValue;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unambiguous JSON value")
    }
    fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(v)))
    }
    fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::from(v)))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::from(v)))
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::from(v)))
    }
    fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(v.into())))
    }
    fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }
    fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element::<UniqueValue>()? {
            out.push(v.0)
        }
        Ok(UniqueValue(Value::Array(out)))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some((k, v)) = map.next_entry::<String, UniqueValue>()? {
            if out.insert(k, v.0).is_some() {
                return Err(serde::de::Error::custom("duplicate JSON field"));
            }
        }
        Ok(UniqueValue(Value::Object(out)))
    }
}
fn object(v: &Value) -> Result<&serde_json::Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| anyhow!("expected an inventory object"))
}

fn text(v: &Value, field: &str) -> Result<Option<String>> {
    let Some(raw) = object(v)?.get(field) else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    let s = raw
        .as_str()
        .ok_or_else(|| anyhow!("inventory field {field} must be text"))?;
    if s.len() > MAX_FIELD || s.chars().any(char::is_control) {
        bail!("invalid inventory field {field}")
    }
    if s.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(s.to_owned()))
}

fn required(v: &Value, field: &str) -> Result<String> {
    text(v, field)?.ok_or_else(|| anyhow!("missing inventory field {field}"))
}

fn array<'a>(v: &'a Value, field: &str) -> Result<&'a [Value]> {
    match object(v)?.get(field) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(rows)) => Ok(rows),
        _ => bail!("inventory field {field} must be an array"),
    }
}

fn check_ref(seen: &mut BTreeSet<String>, reference: &Option<String>) -> Result<()> {
    if let Some(r) = reference {
        if !seen.insert(r.clone()) {
            bail!("duplicate inventory component reference")
        }
    }
    Ok(())
}

fn cdx_licenses(v: &Value) -> Result<Vec<LicenseEvidence>> {
    let mut out = Vec::new();
    for row in array(v, "licenses")? {
        let expression = text(row, "expression")?;
        let license = object(row)?.get("license").filter(|v| !v.is_null());
        if expression.is_some() == license.is_some() {
            bail!("ambiguous CycloneDX license choice")
        }
        let (kind, value, acknowledgement) = match (expression, license) {
            (Some(s), None) => ("expression", s, text(row, "acknowledgement")?),
            (None, Some(l)) => match (text(l, "id")?, text(l, "name")?) {
                (Some(id), None) => ("id", id, text(l, "acknowledgement")?),
                (None, Some(name)) => ("name", name, text(l, "acknowledgement")?),
                _ => bail!("CycloneDX license requires an unambiguous id or name"),
            },
            _ => unreachable!(),
        };
        out.push(LicenseEvidence {
            source: "cyclonedx.licenses".into(),
            kind: kind.into(),
            value,
            acknowledgement,
        });
    }
    Ok(out)
}

fn hashes(v: &Value, list: &str, alg: &str, content: &str) -> Result<Vec<HashEvidence>> {
    array(v, list)?
        .iter()
        .map(|row| {
            Ok(HashEvidence {
                algorithm: required(row, alg)?,
                value: required(row, content)?,
            })
        })
        .collect()
}

fn trivy_properties(v: &Value) -> Result<Vec<PropertyEvidence>> {
    // Deliberate allowlist: never extract arbitrary properties, license text,
    // environment variables, or unknown source fields.
    const ALLOWED: &[&str] = &[
        "aquasecurity:trivy:Class",
        "aquasecurity:trivy:Type",
        "aquasecurity:trivy:PkgType",
        "aquasecurity:trivy:PkgID",
        "aquasecurity:trivy:SchemaVersion",
        "aquasecurity:trivy:SourcedDigest",
        "aquasecurity:trivy:ImageID",
        "aquasecurity:trivy:DiffID",
    ];
    let mut out = Vec::new();
    for row in array(v, "properties")? {
        let name = required(row, "name")?;
        if ALLOWED.contains(&name.as_str()) {
            out.push(PropertyEvidence {
                name,
                value: required(row, "value")?,
            });
        }
    }
    Ok(out)
}

fn push_cdx(
    v: &Value,
    pointer: String,
    parent_reference: Option<String>,
    is_subject: bool,
    depth: usize,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<InventoryComponent>,
) -> Result<()> {
    if depth > MAX_DEPTH || out.len() >= MAX_COMPONENTS {
        bail!("inventory component limit exceeded")
    }
    let reference = text(v, "bom-ref")?;
    check_ref(seen, &reference)?;
    let purls = text(v, "purl")?.into_iter().collect();
    out.push(InventoryComponent {
        reference: reference.clone(),
        parent_reference,
        source_pointer: pointer.clone(),
        kind: Some(required(v, "type")?),
        group: text(v, "group")?,
        name: required(v, "name")?,
        version: text(v, "version")?,
        purls,
        licenses: cdx_licenses(v)?,
        hashes: hashes(v, "hashes", "alg", "content")?,
        trivy_properties: trivy_properties(v)?,
        is_subject,
    });
    for (i, child) in array(v, "components")?.iter().enumerate() {
        push_cdx(
            child,
            format!("{pointer}/components/{i}"),
            reference.clone(),
            false,
            depth + 1,
            seen,
            out,
        )?;
    }
    Ok(())
}

fn spdx_package(
    v: &Value,
    pointer: String,
    subjects: &BTreeSet<String>,
    seen: &mut BTreeSet<String>,
) -> Result<InventoryComponent> {
    // Some exported inventories omit a package SPDXID. Keep its exact pointer
    // and unknown reference; never generate an ID or claim full SPDX validity.
    let reference = text(v, "SPDXID")?;
    check_ref(seen, &reference)?;
    let mut purls = Vec::new();
    for row in array(v, "externalRefs")? {
        if text(row, "referenceCategory")?.as_deref() == Some("PACKAGE-MANAGER")
            && text(row, "referenceType")?.as_deref() == Some("purl")
        {
            purls.push(required(row, "referenceLocator")?);
        }
    }
    let mut licenses = Vec::new();
    for field in ["licenseDeclared", "licenseConcluded"] {
        if let Some(value) = text(v, field)? {
            let kind = match value.as_str() {
                "NONE" => "none",
                "NOASSERTION" => "noassertion",
                _ => "expression",
            };
            licenses.push(LicenseEvidence {
                source: format!("spdx.{field}"),
                kind: kind.into(),
                value,
                acknowledgement: None,
            });
        }
    }
    let is_subject = reference.as_ref().is_some_and(|r| subjects.contains(r));
    Ok(InventoryComponent {
        reference,
        parent_reference: None,
        source_pointer: pointer,
        kind: text(v, "primaryPackagePurpose")?,
        group: None,
        name: required(v, "name")?,
        version: text(v, "versionInfo")?,
        purls,
        licenses,
        hashes: hashes(v, "checksums", "algorithm", "checksumValue")?,
        trivy_properties: Vec::new(),
        is_subject,
    })
}

/// Supported source subset: CycloneDX JSON 1.4–1.6 and SPDX JSON 2.2/2.3.
/// Does not validate the complete standard, parse PURLs, infer package
/// identities or traverse dependency graphs. Unsupported formats fail closed.
pub fn parse_sbom_inventory(input: &[u8]) -> Result<Inventory> {
    if input.is_empty() || input.len() > MAX_SBOM_BYTES {
        bail!("invalid SBOM byte size")
    }
    let UniqueValue(root) = serde_json::from_slice(input).context("invalid SBOM JSON")?;
    object(&root)?;
    let mut components = Vec::new();
    let mut seen = BTreeSet::new();
    let (format, spec_version) = match text(&root, "bomFormat")?.as_deref() {
        Some("CycloneDX") => {
            if object(&root)?.contains_key("spdxVersion") {
                bail!("ambiguous SBOM format")
            }
            let spec = required(&root, "specVersion")?;
            if !matches!(spec.as_str(), "1.4" | "1.5" | "1.6") {
                bail!("unsupported CycloneDX version")
            }
            if let Some(metadata) = root.get("metadata").filter(|v| !v.is_null()) {
                if let Some(subject) = object(metadata)?.get("component").filter(|v| !v.is_null()) {
                    push_cdx(
                        subject,
                        "/metadata/component".into(),
                        None,
                        true,
                        0,
                        &mut seen,
                        &mut components,
                    )?;
                }
            }
            for (i, row) in array(&root, "components")?.iter().enumerate() {
                push_cdx(
                    row,
                    format!("/components/{i}"),
                    None,
                    false,
                    0,
                    &mut seen,
                    &mut components,
                )?;
            }
            ("cyclonedx_json", spec)
        }
        Some(_) => bail!("unsupported SBOM format"),
        None => {
            let spec = required(&root, "spdxVersion")?;
            if !matches!(spec.as_str(), "SPDX-2.2" | "SPDX-2.3") {
                bail!("unsupported SPDX version")
            }
            let document = required(&root, "SPDXID")?;
            required(&root, "name")?;
            let mut subjects = BTreeSet::new();
            for row in array(&root, "documentDescribes")? {
                let s = row
                    .as_str()
                    .ok_or_else(|| anyhow!("invalid SPDX documentDescribes"))?;
                if s.len() > MAX_FIELD || s.chars().any(char::is_control) {
                    bail!("invalid SPDX subject")
                }
                subjects.insert(s.to_owned());
            }
            for row in array(&root, "relationships")? {
                if text(row, "relationshipType")?.as_deref() == Some("DESCRIBES") {
                    if text(row, "spdxElementId")?.as_deref() == Some(document.as_str()) {
                        subjects.insert(required(row, "relatedSpdxElement")?);
                    }
                }
            }
            for (i, row) in array(&root, "packages")?.iter().enumerate() {
                if components.len() >= MAX_COMPONENTS {
                    bail!("inventory component limit exceeded")
                }
                components.push(spdx_package(
                    row,
                    format!("/packages/{i}"),
                    &subjects,
                    &mut seen,
                )?);
            }
            ("spdx_json", spec)
        }
    };
    Ok(Inventory {
        format,
        spec_version,
        input_sha256: hex::encode(apeiron::crypto::sha256::sha256(input)),
        components,
    })
}
