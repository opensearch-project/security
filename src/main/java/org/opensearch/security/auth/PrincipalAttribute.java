/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.auth;

import java.io.IOException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.opensearch.Version;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParseException;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rule.MatchLabel;
import org.opensearch.rule.attribute_extractor.AttributeExtractor;
import org.opensearch.rule.autotagging.Attribute;
import org.opensearch.rule.storage.AttributeValueStore;

/**
 * Security attribute for the rules. Example:
 * principal: {
 *   "username": ["alice", "bob"],
 *   "role": ["admin"],
 *   "backend_role": ["engineering"]
 * }
 * @opensearch.experimental
 */
public enum PrincipalAttribute implements Attribute {
    /**
     * Represents the principal attribute
     */
    PRINCIPAL("principal");

    /**
     * Represents the username subfield
     */
    public static final String USERNAME = "username";
    /**
     * Represents the role subfield, matched against the user's mapped security roles
     */
    public static final String ROLE = "role";
    /**
     * Represents the backend role subfield, matched against the user's backend roles (for example LDAP groups,
     * SAML or JWT roles, or IAM role ARNs) as they are before role mapping
     */
    public static final String BACKEND_ROLE = "backend_role";
    /**
     * Weights rank the subfields username, then role, then backend_role, for exact matches. Scores are summed per rule
     * over every request value that matches, and a wildcard match is scaled by how much of the value its prefix covers.
     */
    private static final float ROLE_WEIGHT = 0.09f;
    private static final Map<String, Float> WEIGHTED_SUBFIELDS = Map.of(USERNAME, 1f, ROLE, ROLE_WEIGHT, BACKEND_ROLE, 0.008f);
    /**
     * A rule's summed backend_role score is mapped through s * B / (s + B), with B one exact role match. Users can have
     * many backend roles (for example LDAP groups) and one wildcard value can match all of them; the mapping keeps the
     * total below one exact role match while still ranking a rule that matches more higher, so rules don't tie.
     */
    private static final float BACKEND_ROLE_SCORE_BOUND = ROLE_WEIGHT;
    private final String name;

    PrincipalAttribute(String name) {
        this.name = name;
        validateAttribute();
    }

    @Override
    public String getName() {
        return name;
    }

    /**
     * backend_role values need every node on 3.11.0 or later: older nodes reject the subfield, so a rule holding one
     * would stop them loading any rule. Rules can't be created or updated with one until every node is on 3.11.0, but an
     * older node that joins afterwards isn't refused; deleting the backend_role rules lets it load rules again.
     */
    @Override
    public Version getMinimalSupportedVersion(String value) {
        return value.startsWith(BACKEND_ROLE + '|') ? Version.V_3_11_0 : Version.V_EMPTY;
    }

    @Override
    public Map<String, Float> getWeightedSubfields() {
        return WEIGHTED_SUBFIELDS;
    }

    /**
     * Parses the attribute values for security attribute
     * Example:
     * {
     * "username": ["alice"],
     * "role": ["all_access"],
     * "backend_role": ["eng"]
     * }
     * will be parsed into a set with values "username|alice", "role|all_access" and "backend_role|eng"
     *
     * @param parser the XContent parser
     */
    @Override
    public Set<String> fromXContentParseAttributeValues(XContentParser parser) throws IOException {
        Set<String> resultSet = new HashSet<>();

        if (parser.currentToken() != XContentParser.Token.START_OBJECT) {
            throw new XContentParseException(
                parser.getTokenLocation(),
                "Expected START_OBJECT token for " + getName() + " attribute but got " + parser.currentToken()
            );
        }
        Set<String> allowedSubfieldsName = WEIGHTED_SUBFIELDS.keySet();
        while (parser.nextToken() != XContentParser.Token.END_OBJECT) {
            String subFieldName = parser.currentName();
            parser.nextToken();
            if (!allowedSubfieldsName.contains(subFieldName)) {
                throw new XContentParseException(
                    parser.getTokenLocation(),
                    "Invalid field: " + subFieldName + ". Allowed fields are: " + String.join(", ", allowedSubfieldsName)
                );
            }
            resultSet.addAll(
                Attribute.super.fromXContentParseAttributeValues(parser).stream()
                    .map(s -> subFieldName + '|' + s)
                    .collect(Collectors.toSet())
            );
        }

        return resultSet;
    }

    @Override
    public void toXContentWriteAttributeValues(XContentBuilder builder, Set<String> values) throws IOException {
        builder.startObject(getName());
        Map<String, Set<String>> grouped = new HashMap<>();
        // For each string in the values set, split it into two parts using the first '|' as delimiter:
        // parts[0] is the prefix (e.g., "username", "role" or "backend_role")
        // parts[1] is the actual value (e.g., "name1", "role1")
        for (String value : values) {
            String[] parts = parsePrincipalValue(value);
            assert parts.length == 2;
            grouped.computeIfAbsent(parts[0], k -> new HashSet<>()).add(parts[1]);
        }
        for (Map.Entry<String, Set<String>> entry : grouped.entrySet()) {
            builder.array(entry.getKey(), entry.getValue().toArray(new String[0]));
        }
        builder.endObject();
    }

    @Override
    public List<MatchLabel<String>> findAttributeMatches(
        AttributeExtractor<String> attributeExtractor,
        AttributeValueStore<String, String> attributeValueStore
    ) {
        Map<String, Float> scoreMap = new HashMap<>();
        Map<String, Float> backendRoleScoreMap = new HashMap<>();

        for (String value : attributeExtractor.extract()) {
            List<MatchLabel<String>> matches = attributeValueStore.getMatches(value);
            String subField = parsePrincipalValue(value)[0];
            assert WEIGHTED_SUBFIELDS.containsKey(subField);
            float weight = WEIGHTED_SUBFIELDS.get(subField);
            for (MatchLabel<String> entry : matches) {
                if (BACKEND_ROLE.equals(subField)) {
                    // Kept apart so the total can be bounded before it's added.
                    backendRoleScoreMap.merge(entry.getFeatureValue(), entry.getMatchScore() * weight, Float::sum);
                } else {
                    scoreMap.merge(entry.getFeatureValue(), entry.getMatchScore() * weight, Float::sum);
                }
            }
        }
        backendRoleScoreMap.forEach((label, score) -> scoreMap.merge(label, boundBackendRoleScore(score), Float::sum));

        return scoreMap.entrySet()
            .stream()
            .map(e -> new MatchLabel<>(e.getKey(), e.getValue()))
            .sorted((a, b) -> Float.compare(b.getMatchScore(), a.getMatchScore()))
            .collect(Collectors.toList());
    }

    private static float boundBackendRoleScore(float score) {
        return score * BACKEND_ROLE_SCORE_BOUND / (score + BACKEND_ROLE_SCORE_BOUND);
    }

    private String[] parsePrincipalValue(String principalValue) {
        return principalValue.split("\\|", 2);
    }
}
