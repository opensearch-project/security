## Version 2.19.9 Release Notes

Compatible with OpenSearch and OpenSearch Dashboards version 2.19.9

### Bug Fixes

* Fix null field name handling in DlsFlsFilterLeafReader.isMasked that caused HTTP 500 errors on `_geo_distance` sorts ([#6806](https://github.com/opensearch-project/security/pull/6806))
* Reject term and phrase suggestions on indices with document-level security, field-level security, or field masking to prevent information leakage ([#6865](https://github.com/opensearch-project/security/pull/6865))
* Reject reserved internal identity prefixes in JWT subjects, impersonation targets, and user/role injection to prevent authentication bypass ([#6833](https://github.com/opensearch-project/security/pull/6833))
* Fix compliance read history dropping `_routing` and other string stored fields ([#6867](https://github.com/opensearch-project/security/pull/6867))

### Maintenance

* Remediate 4 CVEs by bumping `at.yawk.lz4:lz4-java` from 1.11.1 to 1.11.4 ([#6843](https://github.com/opensearch-project/security/pull/6843))
