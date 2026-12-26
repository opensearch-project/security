/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.auth.http.saml;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.common.Nullable;
import org.opensearch.common.settings.Settings;

import org.opensaml.saml.saml2.core.NameID;

/**
 * The keys of the {@code validator} section of a SAML auth domain.
 * <p>
 * The section used to be passed to java-saml as {@code onelogin.saml2.*} properties. The keys that affect the validation
 * of responses or the content of requests keep their names and java-saml's defaults; for {@code strict} and
 * {@code security.reject_unsolicited_responses_with_inresponseto} the defaults are the values this plugin always passed.
 * Other keys have no effect any more and are reported at startup.
 */
record SamlValidatorSettings( //
    boolean strict, //
    boolean wantXmlValidation, //
    boolean wantAssertionsSigned, //
    boolean wantMessagesSigned, //
    boolean wantAssertionsEncrypted, //
    boolean wantNameId, //
    boolean wantNameIdEncrypted, //
    boolean rejectUnsolicitedResponsesWithInResponseTo, //
    boolean allowDuplicatedAttributeName, //
    boolean rejectDeprecatedAlgorithm, //
    boolean trimNameIds, //
    boolean trimAttributeValues, //
    String spNameIdFormat, //
    List<String> requestedAuthnContext, //
    String requestedAuthnContextComparison, //
    @Nullable String uniqueIdPrefix //
) {

    private static final Logger log = LogManager.getLogger(SamlValidatorSettings.class);

    static final String STRICT = "strict";
    static final String WANT_XML_VALIDATION = "security.want_xml_validation";
    static final String WANT_ASSERTIONS_SIGNED = "security.want_assertions_signed";
    static final String WANT_MESSAGES_SIGNED = "security.want_messages_signed";
    static final String WANT_ASSERTIONS_ENCRYPTED = "security.want_assertions_encrypted";
    static final String WANT_NAMEID = "security.want_nameid";
    static final String WANT_NAMEID_ENCRYPTED = "security.want_nameid_encrypted";
    static final String REJECT_UNSOLICITED_RESPONSES_WITH_INRESPONSETO = "security.reject_unsolicited_responses_with_inresponseto";
    static final String ALLOW_DUPLICATED_ATTRIBUTE_NAME = "security.allow_duplicated_attribute_name";
    static final String REJECT_DEPRECATED_ALGORITHM = "security.reject_deprecated_alg";
    static final String TRIM_NAME_IDS = "parsing.trim_name_ids";
    static final String TRIM_ATTRIBUTE_VALUES = "parsing.trim_attribute_values";
    static final String SP_NAMEID_FORMAT = "sp.nameidformat";
    static final String REQUESTED_AUTHN_CONTEXT = "security.requested_authncontext";
    static final String REQUESTED_AUTHN_CONTEXT_COMPARISON = "security.requested_authncontextcomparison";
    static final String UNIQUE_ID_PREFIX = "unique_id_prefix";

    private static final Set<String> SUPPORTED_KEYS = Set.of(
        STRICT,
        WANT_XML_VALIDATION,
        WANT_ASSERTIONS_SIGNED,
        WANT_MESSAGES_SIGNED,
        WANT_ASSERTIONS_ENCRYPTED,
        WANT_NAMEID,
        WANT_NAMEID_ENCRYPTED,
        REJECT_UNSOLICITED_RESPONSES_WITH_INRESPONSETO,
        ALLOW_DUPLICATED_ATTRIBUTE_NAME,
        REJECT_DEPRECATED_ALGORITHM,
        TRIM_NAME_IDS,
        TRIM_ATTRIBUTE_VALUES,
        SP_NAMEID_FORMAT,
        REQUESTED_AUTHN_CONTEXT,
        REQUESTED_AUTHN_CONTEXT_COMPARISON,
        UNIQUE_ID_PREFIX
    );

    SamlValidatorSettings {
        requestedAuthnContext = List.copyOf(requestedAuthnContext);
    }

    /**
     * @param authDomainSettings the {@code config} section of the SAML auth domain
     */
    static SamlValidatorSettings fromAuthDomainSettings(Settings authDomainSettings) {
        Settings validator = authDomainSettings.getAsSettings("validator");
        warnAboutUnsupportedKeys(validator);

        return new SamlValidatorSettings(
            booleanValue(validator, STRICT, true),
            booleanValue(validator, WANT_XML_VALIDATION, true),
            booleanValue(validator, WANT_ASSERTIONS_SIGNED, false),
            booleanValue(validator, WANT_MESSAGES_SIGNED, false),
            booleanValue(validator, WANT_ASSERTIONS_ENCRYPTED, false),
            booleanValue(validator, WANT_NAMEID, true),
            booleanValue(validator, WANT_NAMEID_ENCRYPTED, false),
            booleanValue(validator, REJECT_UNSOLICITED_RESPONSES_WITH_INRESPONSETO, true),
            booleanValue(validator, ALLOW_DUPLICATED_ATTRIBUTE_NAME, false),
            booleanValue(validator, REJECT_DEPRECATED_ALGORITHM, false),
            booleanValue(validator, TRIM_NAME_IDS, false),
            booleanValue(validator, TRIM_ATTRIBUTE_VALUES, false),
            stringValue(validator, SP_NAMEID_FORMAT, NameID.UNSPECIFIED),
            listValue(validator, REQUESTED_AUTHN_CONTEXT),
            stringValue(validator, REQUESTED_AUTHN_CONTEXT_COMPARISON, "exact"),
            stringValue(validator, UNIQUE_ID_PREFIX, null)
        );
    }

    private static void warnAboutUnsupportedKeys(Settings validator) {
        Set<String> unsupportedKeys = new TreeSet<>(validator.keySet());
        unsupportedKeys.removeAll(SUPPORTED_KEYS);
        if (!unsupportedKeys.isEmpty()) {
            log.warn(
                "The SAML settings validator.{} have no effect. Supported validator settings are {}.",
                unsupportedKeys,
                new TreeSet<>(SUPPORTED_KEYS)
            );
        }
    }

    private static boolean booleanValue(Settings validator, String key, boolean defaultValue) {
        String value = validator.get(key);
        if (value == null) {
            return defaultValue;
        }
        // java-saml parsed these values with Boolean.parseBoolean, so anything but "true" means false
        return Boolean.parseBoolean(value.trim());
    }

    private static String stringValue(Settings validator, String key, String defaultValue) {
        String value = validator.get(key);
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        return value.trim();
    }

    /**
     * java-saml took a comma separated string; a YAML list is accepted as well.
     */
    private static List<String> listValue(Settings validator, String key) {
        return validator.getAsList(key)
            .stream()
            .flatMap(value -> Arrays.stream(value.split(",")))
            .map(String::trim)
            .filter(value -> !value.isEmpty())
            .toList();
    }
}
