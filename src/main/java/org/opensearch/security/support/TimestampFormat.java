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
import java.time.temporal.ChronoUnit;
import java.util.Locale;

/**
 * How the security plugin writes the time stamps it manages itself, such as {@code _system.created_at} and
 * {@code _system.password_changed_at} of an internal user. Both formats are whole seconds, so values have a fixed width and the
 * same order as the time they stand for. The format is chosen when a value is written, existing values are not rewritten.
 */
public enum TimestampFormat {

    /** Seconds since 1970-01-01T00:00:00Z, for example {@code 1797390028}. Has no time zone to be misread. */
    EPOCH_SECONDS {
        @Override
        public String format(final Instant instant) {
            return Long.toString(instant.getEpochSecond());
        }
    },

    /** ISO-8601 in UTC cut to whole seconds, for example {@code 2026-12-16T03:00:28Z}. */
    ISO_8601 {
        @Override
        public String format(final Instant instant) {
            return instant.truncatedTo(ChronoUnit.SECONDS).toString();
        }
    };

    public abstract String format(Instant instant);

    /** The name as written in the settings, for example {@code epoch_seconds}. */
    public String settingValue() {
        return name().toLowerCase(Locale.ROOT);
    }

    /**
     * @throws IllegalArgumentException for anything but {@code epoch_seconds} or {@code iso_8601}
     */
    public static TimestampFormat fromConfiguration(final String value) {
        for (final TimestampFormat format : values()) {
            if (format.settingValue().equals(value)) {
                return format;
            }
        }
        throw new IllegalArgumentException("Unknown time stamp format [" + value + "], expected epoch_seconds or iso_8601");
    }
}
