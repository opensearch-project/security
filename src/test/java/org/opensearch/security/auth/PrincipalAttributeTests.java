/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import org.apache.commons.collections4.trie.PatriciaTrie;
import org.junit.Test;

import org.opensearch.Version;
import org.opensearch.common.xcontent.json.JsonXContent;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParseException;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rule.MatchLabel;
import org.opensearch.rule.attribute_extractor.AttributeExtractor;
import org.opensearch.rule.autotagging.Attribute;
import org.opensearch.rule.storage.AttributeValueStore;
import org.opensearch.rule.storage.DefaultAttributeValueStore;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class PrincipalAttributeTests {

    private static AttributeExtractor<String> extractorFor(String... values) {
        return new AttributeExtractor<>() {
            @Override
            public Attribute getAttribute() {
                return PrincipalAttribute.PRINCIPAL;
            }

            @Override
            public Iterable<String> extract() {
                return List.of(values);
            }

            @Override
            public LogicalOperator getLogicalOperator() {
                return LogicalOperator.OR;
            }
        };
    }

    private static Set<String> featureValues(List<MatchLabel<String>> matches) {
        return matches.stream().map(MatchLabel::getFeatureValue).collect(Collectors.toSet());
    }

    @Test
    public void testExactUsernameStillMatches() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("username|alice", "group_a");

        List<MatchLabel<String>> matches = PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor("username|alice"), store);
        assertEquals(Set.of("group_a"), featureValues(matches));
    }

    @Test
    public void testExactUsernameDoesNotPrefixMatch() {
        // A stored value without a trailing wildcard must not match a longer request value.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("username|dev", "group_a");

        List<MatchLabel<String>> matches = PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor("username|dev_john"), store);
        assertTrue(matches.isEmpty());
    }

    @Test
    public void testWildcardUsernamePrefixMatches() {
        // A stored value ending in '*' prefix-matches request usernames sharing the stem.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("username|dev*", "group_a");

        assertEquals(
            Set.of("group_a"),
            featureValues(PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor("username|dev"), store))
        );
        assertEquals(
            Set.of("group_a"),
            featureValues(PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor("username|dev_john"), store))
        );
    }

    @Test
    public void testWildcardRoleAppliesRoleWeight() {
        // Role matches are scored by the role subfield weight (0.09), not the username weight.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("role|admin*", "group_a");

        List<MatchLabel<String>> matches = PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor("role|administrator"), store);
        assertEquals(1, matches.size());
        assertEquals("group_a", matches.get(0).getFeatureValue());
        // request "role|administrator" (18 chars) against stem "role|admin" (10 chars) -> 10/18, times role weight 0.09.
        assertEquals(10f / 18f * 0.09f, matches.get(0).getMatchScore(), 1e-6f);
    }

    @Test
    public void testParseBackendRoleSubfield() throws IOException {
        Set<String> values = parse("{\"username\":[\"alice\"],\"role\":[\"all_access\"],\"backend_role\":[\"eng\",\"ops*\"]}");
        assertEquals(Set.of("username|alice", "role|all_access", "backend_role|eng", "backend_role|ops*"), values);
    }

    @Test
    public void testParseRejectsUnknownSubfield() {
        XContentParseException e = assertThrows(XContentParseException.class, () -> parse("{\"group\":[\"eng\"]}"));
        assertTrue(e.getMessage().contains("Invalid field: group"));
        assertTrue(e.getMessage().contains("backend_role"));
    }

    @Test
    public void testWriteRoundTripsBackendRoleSubfield() throws IOException {
        Set<String> values = Set.of("username|alice", "backend_role|cn=eng,ou=groups,dc=example,dc=com", "backend_role|a|b");
        XContentBuilder builder = JsonXContent.contentBuilder().startObject();
        PrincipalAttribute.PRINCIPAL.toXContentWriteAttributeValues(builder, values);
        builder.endObject();
        try (XContentParser parser = createParser(builder.toString())) {
            parser.nextToken(); // START_OBJECT
            parser.nextToken(); // FIELD_NAME "principal"
            parser.nextToken(); // START_OBJECT
            assertEquals(values, PrincipalAttribute.PRINCIPAL.fromXContentParseAttributeValues(parser));
        }
    }

    @Test
    public void testBackendRoleMatchScoresBackendRoleWeight() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|eng", "rule_a");

        List<MatchLabel<String>> matches = findMatches(store, List.of("backend_role|eng"));
        assertEquals(1, matches.size());
        assertEquals("rule_a", matches.get(0).getFeatureValue());
        assertEquals(0.008f, matches.get(0).getMatchScore(), 1e-6f);
    }

    @Test
    public void testWildcardBackendRoleMatchScoresScaledWeight() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|eng*", "rule_a");

        List<MatchLabel<String>> matches = findMatches(store, List.of("backend_role|engineering"));
        assertEquals(1, matches.size());
        // request "backend_role|engineering" (24 chars) against stem "backend_role|eng" (16 chars) -> 16/24, times 0.008.
        assertEquals(16f / 24f * 0.008f, matches.get(0).getMatchScore(), 1e-6f);
    }

    @Test
    public void testExactRoleOutranksExactBackendRoles() {
        // One exact role match against a rule matching 10 of the user's backend roles exactly.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("role|all_access", "role_rule");
        List<String> request = new ArrayList<>(List.of("role|all_access"));
        for (int i = 0; i < 10; i++) {
            store.put("backend_role|br" + i, "backend_role_rule");
            request.add("backend_role|br" + i);
        }

        List<MatchLabel<String>> matches = findMatches(store, request);
        assertEquals(2, matches.size());
        assertEquals("role_rule", matches.get(0).getFeatureValue());
        assertEquals(0.09f, matches.get(0).getMatchScore(), 1e-6f);
        assertEquals("backend_role_rule", matches.get(1).getFeatureValue());
        assertEquals(0.008f, matches.get(1).getMatchScore(), 1e-6f);
    }

    @Test
    public void testWildcardBackendRoleMatchingManyRolesStaysBelowExactRole() {
        // One wildcard value matches every one of a user's 50 LDAP groups; summed, that would pass an exact role.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("role|analyst", "role_rule");
        store.put("backend_role|cn=*", "backend_role_rule");
        List<String> request = new ArrayList<>(List.of("role|analyst"));
        request.addAll(ldapGroups(50));

        List<MatchLabel<String>> matches = findMatches(store, request);
        assertEquals(2, matches.size());
        assertEquals("role_rule", matches.get(0).getFeatureValue());
        assertEquals(0.09f, matches.get(0).getMatchScore(), 1e-6f);
        assertEquals("backend_role_rule", matches.get(1).getFeatureValue());
        // Best match is the shortest group, "backend_role|cn=team-0,ou=groups,dc=example,dc=com" (50 chars), by "backend_role|cn=" (16
        // chars).
        assertEquals(16f / 50f * 0.008f, matches.get(1).getMatchScore(), 1e-6f);
    }

    @Test
    public void testExactBackendRoleOutranksWildcardMatchingManyGroups() {
        // For a user with 20 groups, a rule matching all of them by "*" must not beat a rule matching one exactly.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|*", "wildcard_rule");
        store.put("backend_role|cn=team-3,ou=groups,dc=example,dc=com", "exact_rule");

        List<MatchLabel<String>> matches = findMatches(store, ldapGroups(20));
        assertEquals(2, matches.size());
        assertEquals("exact_rule", matches.get(0).getFeatureValue());
        assertEquals(0.008f, matches.get(0).getMatchScore(), 1e-6f);
        assertEquals("wildcard_rule", matches.get(1).getFeatureValue());
    }

    @Test
    public void testRuleMatchingMoreBackendRolesTiesWithRuleMatchingOne() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|g1", "one_rule");
        store.put("backend_role|g1", "two_rule");
        store.put("backend_role|g2", "two_rule");

        List<MatchLabel<String>> matches = findMatches(store, List.of("backend_role|g1", "backend_role|g2"));
        assertEquals(2, matches.size());
        assertEquals(0.008f, matches.get(0).getMatchScore(), 1e-6f);
        assertEquals(0.008f, matches.get(1).getMatchScore(), 1e-6f);
    }

    @Test
    public void testMoreSpecificBackendRoleRuleWinsWhenBothMatchManyRoles() {
        // Both rules match all 50 groups; the closer prefix ranks first.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|cn=*", "broad_rule");
        store.put("backend_role|cn=team-*", "specific_rule");

        List<MatchLabel<String>> matches = findMatches(store, ldapGroups(50));
        assertEquals(2, matches.size());
        assertEquals("specific_rule", matches.get(0).getFeatureValue());
        assertTrue(matches.get(0).getMatchScore() - matches.get(1).getMatchScore() > 1e-4f);
    }

    @Test
    public void testBackendRoleScoreAddsToRoleScore() {
        // A rule matched on a role and on a backend role scores the role plus the backend role.
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("role|all_access", "rule_a");
        store.put("backend_role|eng", "rule_a");

        List<MatchLabel<String>> matches = findMatches(store, List.of("role|all_access", "backend_role|eng"));
        assertEquals(1, matches.size());
        assertEquals(0.09f + 0.008f, matches.get(0).getMatchScore(), 1e-6f);
    }

    @Test
    public void testOnlyBackendRoleValuesNeedTheirVersion() {
        assertEquals(Version.V_3_11_0, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("backend_role|eng"));
        assertEquals(Version.V_3_11_0, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("backend_role|cn=*"));
        assertEquals(Version.V_3_11_0, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("backend_role|"));
        assertEquals(Version.V_EMPTY, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("username|alice"));
        assertEquals(Version.V_EMPTY, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("role|admin"));
        assertEquals(Version.V_EMPTY, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("role|backend_role"));
        assertEquals(Version.V_EMPTY, PrincipalAttribute.PRINCIPAL.getMinimalSupportedVersion("username|backend_role|eng"));
    }

    @Test
    public void testRoleValueDoesNotMatchBackendRoleRule() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("backend_role|eng", "group_a");

        assertTrue(findMatches(store, List.of("role|eng")).isEmpty());
        assertEquals(Set.of("group_a"), featureValues(findMatches(store, List.of("backend_role|eng"))));
    }

    @Test
    public void testBackendRoleValueDoesNotMatchRoleRule() {
        AttributeValueStore<String, String> store = new DefaultAttributeValueStore<>(new PatriciaTrie<>());
        store.put("role|eng", "group_a");
        store.put("role|en*", "group_b");

        assertTrue(findMatches(store, List.of("backend_role|eng")).isEmpty());
        assertEquals(Set.of("group_a", "group_b"), featureValues(findMatches(store, List.of("role|eng"))));
    }

    private static List<MatchLabel<String>> findMatches(AttributeValueStore<String, String> store, List<String> request) {
        return PrincipalAttribute.PRINCIPAL.findAttributeMatches(extractorFor(request.toArray(new String[0])), store);
    }

    private static List<String> ldapGroups(int count) {
        List<String> groups = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            groups.add("backend_role|cn=team-" + i + ",ou=groups,dc=example,dc=com");
        }
        return groups;
    }

    private static Set<String> parse(String principalJson) throws IOException {
        try (XContentParser parser = createParser(principalJson)) {
            parser.nextToken();
            return PrincipalAttribute.PRINCIPAL.fromXContentParseAttributeValues(parser);
        }
    }

    private static XContentParser createParser(String json) throws IOException {
        return JsonXContent.jsonXContent.createParser(NamedXContentRegistry.EMPTY, DeprecationHandler.THROW_UNSUPPORTED_OPERATION, json);
    }
}
