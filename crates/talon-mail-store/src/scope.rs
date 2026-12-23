//! The tenant scope: the only way to read the record.
//!
//! Every read in this crate takes a [`TenantScope`]. A scope names the tenant the
//! caller was authenticated as and the exact set of tenant ids its rows may come
//! from: one id for an ordinary tenant, the union of a client list for an MSP.
//! The union is computed here, from the `Tenant` rows' `parent_id` edges, so an
//! MSP view is a server-side set - never a wildcard token.

use std::collections::BTreeSet;

use crate::Tenant;

/// The tenants one authenticated caller may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantScope {
    root: String,
    allowed: BTreeSet<String>,
}

impl TenantScope {
    /// The scope of one tenant: itself only.
    #[must_use]
    pub fn tenant(tenant_id: impl Into<String>) -> Self {
        let root = tenant_id.into();
        let mut allowed = BTreeSet::new();
        allowed.insert(root.clone());
        TenantScope { root, allowed }
    }

    /// The union scope of an MSP and the clients it names.
    pub fn msp(
        msp_id: impl Into<String>,
        clients: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let root = msp_id.into();
        let mut allowed = BTreeSet::new();
        allowed.insert(root.clone());
        allowed.extend(clients.into_iter().map(Into::into));
        TenantScope { root, allowed }
    }

    /// Compute the scope of `tenant_id` over the tenant rows: a client or owner
    /// sees itself; an MSP sees itself and every client whose `parent_id` is it,
    /// transitively. Unknown ids get a scope of themselves, which reads nothing.
    #[must_use]
    pub fn resolve(tenants: &[Tenant], tenant_id: &str) -> Self {
        let mut allowed = BTreeSet::new();
        let mut frontier = vec![tenant_id.to_string()];
        while let Some(id) = frontier.pop() {
            if !allowed.insert(id.clone()) {
                continue;
            }
            for tenant in tenants {
                if tenant.parent_id.as_deref() == Some(id.as_str()) && !allowed.contains(&tenant.id)
                {
                    frontier.push(tenant.id.clone());
                }
            }
        }
        TenantScope {
            root: tenant_id.to_string(),
            allowed,
        }
    }

    /// The tenant the caller authenticated as.
    #[must_use]
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Every tenant id this scope may read, in sorted order.
    pub fn tenants(&self) -> impl Iterator<Item = &str> {
        self.allowed.iter().map(String::as_str)
    }

    /// May a row of `tenant_id` be read?
    #[must_use]
    pub fn allows(&self, tenant_id: &str) -> bool {
        self.allowed.contains(tenant_id)
    }

    /// The scope narrowed to one tenant, or `None` when that tenant is outside
    /// this scope. Used where a path carries a tenant id: an id outside the
    /// scope is answered as not-found, never as forbidden-with-existence.
    pub fn narrow(&self, tenant_id: &str) -> Option<TenantScope> {
        if self.allows(tenant_id) {
            Some(TenantScope::tenant(tenant_id))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RowMeta, TenantKind};

    fn tenant(id: &str, kind: TenantKind, parent: Option<&str>) -> Tenant {
        Tenant {
            id: id.into(),
            meta: RowMeta::new(id, 0, "test"),
            name: id.into(),
            kind,
            parent_id: parent.map(str::to_string),
            zone_slots: Vec::new(),
            created_at: 0,
        }
    }

    #[test]
    fn a_plain_tenant_sees_only_itself() {
        let scope = TenantScope::tenant("acme");
        assert!(scope.allows("acme"));
        assert!(!scope.allows("globex"));
        assert_eq!(scope.tenants().collect::<Vec<_>>(), vec!["acme"]);
    }

    #[test]
    fn an_msp_scope_is_the_union_of_its_clients() {
        let tenants = vec![
            tenant("msp", TenantKind::Msp, None),
            tenant("client-a", TenantKind::Client, Some("msp")),
            tenant("client-b", TenantKind::Client, Some("msp")),
            tenant("other", TenantKind::Client, None),
        ];
        let scope = TenantScope::resolve(&tenants, "msp");
        assert_eq!(
            scope.tenants().collect::<Vec<_>>(),
            vec!["client-a", "client-b", "msp"]
        );
        assert!(!scope.allows("other"));
    }

    #[test]
    fn a_client_scope_does_not_see_its_parent() {
        let tenants = vec![
            tenant("msp", TenantKind::Msp, None),
            tenant("client-a", TenantKind::Client, Some("msp")),
        ];
        let scope = TenantScope::resolve(&tenants, "client-a");
        assert_eq!(scope.tenants().collect::<Vec<_>>(), vec!["client-a"]);
    }

    #[test]
    fn narrowing_outside_the_scope_is_none() {
        let scope = TenantScope::tenant("acme");
        assert!(scope.narrow("acme").is_some());
        assert!(scope.narrow("globex").is_none());
    }

    #[test]
    fn an_unknown_tenant_reads_nothing_but_itself() {
        let scope = TenantScope::resolve(&[], "ghost");
        assert_eq!(scope.tenants().collect::<Vec<_>>(), vec!["ghost"]);
    }
}
