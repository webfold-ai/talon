//! Offline posture for a Kubernetes List from a single trusted cluster.
//! Runtime adapters project only allowlisted fields into the shared rule engine.
use crate::{SecRule, fires};
use serde_json::{Value, json};

pub fn posture(list: &Value) -> Result<Vec<Value>, &'static str> {
    if list.pointer("/metadata/continue").and_then(Value::as_str).is_some_and(|s| !s.is_empty()) {
        return Err("partial inventory");
    }
    let mut out = Vec::new();
    for obj in list["items"].as_array().ok_or("expected Kubernetes List")? {
        let kind = obj["kind"].as_str().ok_or("missing kind")?;
        let spec = match kind {
            "Pod" => &obj["spec"],
            "Deployment" | "DaemonSet" | "StatefulSet" | "Job" => &obj["spec"]["template"]["spec"],
            "CronJob" => &obj["spec"]["jobTemplate"]["spec"]["template"]["spec"],
            _ => continue,
        };
        let name = obj["metadata"]["name"].as_str().ok_or("missing name")?;
        let ns = obj["metadata"]["namespace"].as_str().ok_or("missing namespace")?;
        let mut report = |rule: &str, container: &str| out.push(json!({
            "rule":rule,"namespace":ns,"kind":kind,"name":name,"container":container
        }));
        if spec["hostNetwork"] == true { report("host-network", ""); }
        if kind == "Deployment" && obj["spec"]["replicas"].as_u64().unwrap_or(1) >
            obj["status"]["availableReplicas"].as_u64().unwrap_or(0) && obj["status"].is_object() {
            report("replicas-unavailable", "");
        }
        for key in ["containers","initContainers","ephemeralContainers"] {
            if spec[key].is_null() && key != "containers" { continue; }
            let group = spec[key].as_array().ok_or("invalid container list")?;
            if key == "containers" && group.is_empty() { return Err("empty pod"); }
            for c in group {
                let id = c["name"].as_str().ok_or("missing container name")?;
                if c["securityContext"]["privileged"] == true { report("privileged", id); }
                if key == "ephemeralContainers" { continue; }
                for (resource, rule) in [("cpu","no-cpu-request"), ("memory","no-memory-request")] {
                    if c["resources"]["requests"][resource].is_null()
                        && spec["resources"]["requests"][resource].is_null() { report(rule, id); }
                }
                if key == "containers" && !matches!(kind, "Job" | "CronJob")
                    && spec["restartPolicy"] != "Never" && spec["restartPolicy"] != "OnFailure"
                    && c["readinessProbe"].is_null() { report("no-readiness-probe", id); }
            }
        }
    }
    Ok(out)
}

#[derive(Clone, Copy)]
pub enum Source { Falco, Tetragon, Wazuh }

/// Source and cluster come from the authenticated collector, never the payload.
/// This imports alert metadata, not executable upstream rule languages.
pub fn evaluate(source: Source, cluster: &str, event: &Value, rules: &[SecRule])
    -> Result<Value, &'static str> {
    if cluster.is_empty() { return Err("missing cluster"); }
    let (source, label, severity, ns) = match source {
        Source::Falco => ("falco", &event["rule"], &event["priority"],
            &event["output_fields"]["k8s.ns.name"]),
        Source::Wazuh => ("wazuh", &event["rule"]["description"], &event["rule"]["level"],
            &event["data"]["kubernetes"]["namespace"]),
        Source::Tetragon => {
            let (kind, data) = ["process_exec","process_exit","process_kprobe","process_tracepoint","process_lsm"]
                .into_iter().find_map(|k| event.get(k).map(|v| (k,v))).ok_or("unknown Tetragon event")?;
            let label = data["policy_name"].as_str().unwrap_or(kind);
            return projected(cluster, "tetragon", label, &Value::Null, &data["process"]["pod"]["namespace"], rules);
        }
    };
    projected(cluster, source, label.as_str().ok_or("missing alert label")?, severity, ns, rules)
}

fn projected(cluster: &str, source: &str, label: &str, severity: &Value, ns: &Value, rules: &[SecRule])
    -> Result<Value, &'static str> {
    if label.is_empty() || label.len() > 512 || !(severity.is_null() || severity.is_number() || severity.is_string()) {
        return Err("invalid event fields");
    }
    let mut e = json!({"cluster":cluster,"source":source,"label":label,"severity":severity,"namespace":ns.as_str()});
    let target = e.to_string();
    e["matches"] = json!(rules.iter().filter(|r| fires(r, &target)).map(|r| &r.name).collect::<Vec<_>>());
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_init_and_does_not_export_arguments() -> Result<(), &'static str> {
        let list = json!({"items":[{"kind":"Pod","metadata":{"name":"p","namespace":"a"},
            "spec":{"containers":[{"name":"app"}],"initContainers":[{"name":"init","securityContext":{"privileged":true}}]}}]});
        assert!(posture(&list)?.iter().any(|x| x["rule"]=="privileged" && x["container"]=="init"));
        let e = evaluate(Source::Tetragon,"c",&json!({"process_exec":{"process":{"arguments":"private"}}}),&[])?;
        assert!(!e.to_string().contains("private"));
        assert!(evaluate(Source::Falco,"c",&json!({}),&[]).is_err());
        Ok(())
    }
}
