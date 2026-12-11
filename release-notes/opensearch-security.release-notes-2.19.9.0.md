## Version 2.19.9 Release Notes

Compatible with OpenSearch and OpenSearch Dashboards version 2.19.9

### Bug Fixes

* Fix null field name handling in DlsFlsFilterLeafReader.isMasked that caused HTTP 500 errors on `_geo_distance` sorts ([#6806](https://github.com/opensearch-project/security/pull/6806))
* Reject reserved internal identity prefixes in JWT subjects, impersonation, and user injection to prevent authentication bypass ([#6833](https://github.com/opensearch-project/security/pull/6833))
* Reject term and phrase suggestions on indices with document-level security, field-level security, or field masking to prevent information leakage ([#6865](https://github.com/opensearch-project/security/pull/6865))
* Fix compliance read history dropping `_routing` and other string stored fields ([#6867](https://github.com/opensearch-project/security/pull/6867))

### Maintenance

* Bump lz4-java from 1.11.1 to 1.11.4 to address CVE-2026-106450, CVE-2026-106451, CVE-2026-106452, and CVE-2026-106453 ([#6843](https://github.com/opensearch-project/security/pull/6843))
* Bump snappy-java from 1.1.10.7 to 1.1.10.12 to address CVE-2026-93451 and CVE-2026-108106 ([#6879](https://github.com/opensearch-project/security/pull/6879))
* Bump guava from 33.4.0-jre to 33.8.0-jre to address CVE-2026-102554 ([#6884](https://github.com/opensearch-project/security/pull/6884))
