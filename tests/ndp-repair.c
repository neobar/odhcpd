/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include "../src/ndp-integrity.h"

int main(void)
{
	struct relay_state s = {};
	unsigned part;

	assert(repair_plan(&s, 1, true, false, false, &part) == REPAIR_NONE);
	for (unsigned mask = 1; mask <= RELAY_ALL; mask++) {
		assert(relay_sample(&s, RELAY_ALL ^ mask, 100) == RELAY_GAP);
		assert(repair_plan(&s, 100, true, false, false, &part) == REPAIR_WAIT);
		s.reply = 101;
		assert(relay_sample(&s, RELAY_ALL ^ mask, 101) == RELAY_NEEDED);
		assert(repair_plan(&s, 101, true, true, false, &part) == REPAIR_BLOCKED);
		assert(!part);
		assert(repair_plan(&s, 101, false, false, false, &part) == REPAIR_PREVIEW);
		assert(part == (mask & (~mask + 1)));
		assert(repair_plan(&s, 101, true, false, true, &part) == REPAIR_DEFER);
		assert(s.last_decision == REPAIR_DEFER && part);
		assert(repair_plan(&s, 121, true, false, false, &part) == REPAIR_NONE);
		unsigned missing = mask;
		while (missing) {
			assert(repair_plan(&s, 102, true, false, false, &part) == REPAIR_APPLY);
			assert(part == (missing & (~missing + 1)));
			s.attempted |= part;
			missing &= ~part;
			assert(repair_plan(&s, 102, true, false, false, &part) == REPAIR_BLOCKED);
			relay_sample(&s, RELAY_ALL ^ missing, 102);
		}
		assert(!s.attempted && !s.requested);
	}
	relay_sample(&s, 0, 150);
	s.reply = 151;
	relay_sample(&s, 0, 152);
	relay_sample(&s, 0, 181);
	assert(repair_plan(&s, 181, true, false, false, &part) == REPAIR_WAIT);
	return 0;
}
