/*
 * Supplemental DOS oracle for bitfield_neighbors.c. Use the original
 * declaration to let the compiler choose the layout. A worker probe may
 * supply the same declaration and override the three operations.
 */
#ifndef PROBE_FLAG_ADD
#define main reference_main
#include "../bitfield_neighbors.c"
#undef main
#define PROBE_FLAG_ADD flags_add_level
#define PROBE_FLAG_DISARM flags_disarm
#define PROBE_FLAG_SCORE flags_score
#endif
#ifndef PROBE_FLAG_INIT
#define PROBE_FLAG_INIT() ((void)0)
#endif

static struct FlagBits sample;
static unsigned int tags[] = {0U, 1U, 32767U, 65535U};

static int check_transition(unsigned mode, unsigned level, unsigned armed,
                            unsigned tag, unsigned delta)
{
    unsigned expected;

    sample.mode = mode;
    sample.level = level;
    sample.armed = armed;
    sample.tag = tag;
    PROBE_FLAG_ADD(&sample, delta);
    if (sample.mode != mode || sample.level != level + delta ||
        sample.armed != armed || sample.tag != tag)
        return 1;

    expected = (unsigned short)(tag + mode + (level + delta) * 8U);
    if ((unsigned short)PROBE_FLAG_SCORE(&sample) != (unsigned short)(expected + armed * 256U))
        return 2;

    PROBE_FLAG_DISARM(&sample);
    if (sample.mode != mode || sample.level != level + delta ||
        sample.armed != 0U || sample.tag != tag)
        return 3;
    if ((unsigned short)PROBE_FLAG_SCORE(&sample) != expected)
        return 4;
    return 0;
}

int main(void)
{
    unsigned mode, level, armed, i, delta;
    int failure;

    PROBE_FLAG_INIT();
    for (mode = 0; mode < 8; ++mode)
        for (level = 0; level < 32; ++level)
            for (delta = 0; delta < 32 - level; ++delta)
                for (armed = 0; armed < 2; ++armed)
                    for (i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
                        failure = check_transition(mode, level, armed, tags[i], delta);
                        if (failure != 0)
                            return failure;
                    }
    return 255;
}
