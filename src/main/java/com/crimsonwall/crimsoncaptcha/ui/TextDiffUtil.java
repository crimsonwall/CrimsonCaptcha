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
package com.crimsonwall.crimsoncaptcha.ui;

import java.util.ArrayList;
import java.util.List;

/** Simple LCS line diff used to show how a probe response differs from its baseline. */
public final class TextDiffUtil {

    private TextDiffUtil() {}

    /**
     * Produces a unified-style line diff between two texts.
     *
     * @param oldText the baseline text
     * @param newText the probe text
     * @param maxLines cap on diff output lines
     */
    /** Maximum lines per side considered by the LCS diff (keeps EDT work and stack bounded). */
    private static final int MAX_DIFF_LINES = 300;

    public static String diff(String oldText, String newText, int maxLines) {
        List<String> oldLines = lines(oldText);
        List<String> newLines = lines(newText);
        if ((long) oldLines.size() * newLines.size() > 250_000L) {
            return diffByTruncation(oldLines, newLines, maxLines);
        }
        int[][] lcs = lcsTable(oldLines, newLines);

        List<String> out = new ArrayList<>();
        collectDiff(oldLines, newLines, lcs, 0, 0, out, maxLines);
        if (out.isEmpty()) {
            return "(no differences)";
        }
        return String.join("\n", out);
    }

    private static String diffByTruncation(List<String> oldLines, List<String> newLines, int maxLines) {
        StringBuilder sb = new StringBuilder();
        int max = Math.max(oldLines.size(), newLines.size());
        for (int i = 0; i < max && sb.length() < maxLines * 40; i++) {
            String a = i < oldLines.size() ? oldLines.get(i) : null;
            String b = i < newLines.size() ? newLines.get(i) : null;
            if (a != null && b != null && a.equals(b)) {
                continue;
            }
            if (a != null) {
                sb.append("- ").append(a).append('\n');
            }
            if (b != null) {
                sb.append("+ ").append(b).append('\n');
            }
        }
        return sb.length() == 0 ? "(no differences)" : sb.toString().trim();
    }

    private static List<String> lines(String text) {
        List<String> out = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            out.add("");
            return out;
        }
        for (String line : text.split("\\r?\\n")) {
            if (out.size() >= MAX_DIFF_LINES) {
                out.add("... (diff truncated)");
                break;
            }
            out.add(line.length() > 300 ? line.substring(0, 300) + "..." : line);
        }
        return out;
    }

    private static int[][] lcsTable(List<String> a, List<String> b) {
        int[][] dp = new int[a.size() + 1][b.size() + 1];
        for (int i = a.size() - 1; i >= 0; i--) {
            for (int j = b.size() - 1; j >= 0; j--) {
                dp[i][j] =
                        a.get(i).equals(b.get(j))
                                ? dp[i + 1][j + 1] + 1
                                : Math.max(dp[i + 1][j], dp[i][j + 1]);
            }
        }
        return dp;
    }

    private static void collectDiff(
            List<String> a,
            List<String> b,
            int[][] dp,
            int i,
            int j,
            List<String> out,
            int maxLines) {
        if (out.size() >= maxLines) {
            return;
        }
        if (i < a.size() && j < b.size() && a.get(i).equals(b.get(j))) {
            collectDiff(a, b, dp, i + 1, j + 1, out, maxLines);
        } else if (j < b.size() && (i == a.size() || dp[i][j + 1] >= dp[i + 1][j])) {
            if (out.size() < maxLines) {
                out.add("+ " + b.get(j));
            }
            collectDiff(a, b, dp, i, j + 1, out, maxLines);
        } else if (i < a.size()) {
            if (out.size() < maxLines) {
                out.add("- " + a.get(i));
            }
            collectDiff(a, b, dp, i + 1, j, out, maxLines);
        }
    }
}
