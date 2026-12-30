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
package com.crimsonwall.crimsoncaptcha.test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;

class RunBudgetTest {

    @Test
    void enforcesPerRunAndPerHostCaps() {
        RunBudget budget = new RunBudget(3, 2, 0);
        assertTrue(budget.tryAcquire("a.example"));
        assertTrue(budget.tryAcquire("a.example"));
        assertFalse(budget.tryAcquire("a.example"), "per-host cap reached");
        assertTrue(budget.tryAcquire("b.example"));
        assertTrue(budget.runCapReached());
        assertFalse(budget.tryAcquire("b.example"), "per-run cap reached");
        assertEquals(3, budget.totalRequests());
        assertEquals(2, budget.requestsForHost("a.example"));
    }

    @Test
    void cooldownBlocksHostUntilClockAdvances() {
        AtomicLong now = new AtomicLong(1_000_000_000L);
        RunBudget budget = new RunBudget(10, 10, 2_000, now::get);
        assertTrue(budget.tryAcquire("a.example"));
        budget.onRateLimited("a.example");
        assertTrue(budget.isCoolingDown("a.example"));
        assertFalse(budget.tryAcquire("a.example"));
        assertTrue(budget.tryAcquire("b.example"), "other hosts are unaffected");
        now.addAndGet(2_100_000_000L);
        assertFalse(budget.isCoolingDown("a.example"));
        assertTrue(budget.tryAcquire("a.example"));
    }

    @Test
    void policyHostAllowDenyAndDryRun() {
        RunPolicy policy =
                new RunPolicy(10, 5, 1000, true, false, Set.of("blocked.example"), Set.of("good.example"));
        assertNotNull(policy.hostBlockReason("blocked.example"));
        assertNotNull(policy.hostBlockReason("other.example"));
        assertNull(policy.hostBlockReason("good.example"));
        assertTrue(policy.isRequireScope());
        assertFalse(policy.isDryRun());
        assertTrue(policy.withDryRun(true).isDryRun());
    }
}
