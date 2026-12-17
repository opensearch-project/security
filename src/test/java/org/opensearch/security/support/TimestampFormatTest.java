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

package org.opensearch.security.support;

import java.time.Instant;

import org.junit.Test;

import org.opensearch.common.settings.Settings;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

public class TimestampFormatTest {

    // 2026-12-16T03:00:28.352543Z
    private static final Instant WITH_FRACTION = Instant.parse("2026-12-16T03:00:28.352543Z");
    private static final Instant WITHOUT_FRACTION = Instant.parse("2026-12-16T03:00:28Z");

    @Test
    public void epochSecondsAreWholeSeconds() {
        assertThat(TimestampFormat.EPOCH_SECONDS.format(WITH_FRACTION), is("1797390028"));
        assertThat(TimestampFormat.EPOCH_SECONDS.format(WITHOUT_FRACTION), is("1797390028"));
    }

    @Test
    public void iso8601HasAFixedWidthWhateverTheFraction() {
        assertThat(TimestampFormat.ISO_8601.format(WITH_FRACTION), is("2026-12-16T03:00:28Z"));
        assertThat(TimestampFormat.ISO_8601.format(WITHOUT_FRACTION), is("2026-12-16T03:00:28Z"));
    }

    @Test
    public void settingDefaultsToEpochSeconds() {
        assertThat(SecuritySettings.RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT.get(Settings.EMPTY), is(TimestampFormat.EPOCH_SECONDS));
    }

    @Test
    public void settingAcceptsBothFormats() {
        final var key = ConfigConstants.SECURITY_RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT;
        assertThat(
            SecuritySettings.RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT.get(Settings.builder().put(key, "iso_8601").build()),
            is(TimestampFormat.ISO_8601)
        );
        assertThat(
            SecuritySettings.RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT.get(Settings.builder().put(key, "epoch_seconds").build()),
            is(TimestampFormat.EPOCH_SECONDS)
        );
    }

    @Test
    public void settingRejectsUnknownFormat() {
        final var key = ConfigConstants.SECURITY_RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT;
        assertThrows(
            IllegalArgumentException.class,
            () -> SecuritySettings.RESTAPI_INTERNAL_USER_TIMESTAMP_FORMAT.get(Settings.builder().put(key, "millis").build())
        );
    }
}
