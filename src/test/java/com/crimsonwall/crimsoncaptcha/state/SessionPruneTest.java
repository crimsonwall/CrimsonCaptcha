/*
 * CrimsonCaptcha - Anti-Automation Control Verification for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsoncaptcha.state;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Checks that old session state files are removed to bound disk use. */
class SessionPruneTest {

    @Test
    void keepsOnlyTheNewestFiles(@TempDir Path dir) throws Exception {
        List<Path> files = new ArrayList<>();
        for (int i = 0; i < 25; i++) {
            Path f = dir.resolve("session-" + i + ".json");
            Files.writeString(f, "{\"CW\":" + i + "}");
            // Make each file newer than the one before it.
            Files.setLastModifiedTime(f, java.nio.file.attribute.FileTime.fromMillis(1000L + i));
            files.add(f);
        }
        // A file that is not a session file must stay.
        Path other = dir.resolve("notes.txt");
        Files.writeString(other, "CW-keep");

        SessionStateStore.pruneOldSessions(dir, 10);

        long sessionFiles =
                Files.list(dir).filter(p -> p.getFileName().toString().startsWith("session-")).count();
        assertEquals(10, sessionFiles);
        // The newest ten stay. The oldest are gone.
        assertTrue(Files.exists(files.get(24)));
        assertTrue(Files.exists(files.get(15)));
        assertTrue(!Files.exists(files.get(0)));
        assertTrue(Files.exists(other));
    }

    @Test
    void doesNothingForAMissingDirectory() {
        // The call must not throw when the directory is absent.
        SessionStateStore.pruneOldSessions(Path.of("/does/not/exist/crimson-x"), 5);
    }
}
