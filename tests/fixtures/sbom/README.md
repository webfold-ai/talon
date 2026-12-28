# Trivy fixture attribution

The four JSON fixtures are unchanged from Aqua Security Trivy, commit `b2f6600b80d2763e67901dc84b5a028efc8f6d65`. See TRIVY-LICENSE and TRIVY-NOTICE in this directory.

| Local fixture | Source path |
| --- | --- |
| trivy-empty.spdx.json | pkg/sbom/spdx/v2/testdata/happy/empty-bom.json |
| trivy-license-cyclonedx.json | integration/testdata/fixtures/sbom/license-cyclonedx.json |
| trivy-nested-packages.json | pkg/sbom/cyclonedx/testdata/happy/nested-packages-bom.json |
| trivy-no-relationship.spdx.json | pkg/sbom/spdx/v2/testdata/happy/no-relationship.json |

Source: https://github.com/aquasecurity/trivy/tree/b2f6600b80d2763e67901dc84b5a028efc8f6d65 . These are offline inventory-format fixtures, not evidence of a deployed system or vulnerability.
