/*
 * Supplemental 16-bit DOS oracle for the simple_control fixture.
 * The default build includes the source under a private main name. A rebuilt
 * translation unit can precede this file with main similarly renamed and the
 * three CONTROL_* bindings taken from the same build's function map.
 * Exit codes 1, 2 and 3 identify the first failing function. Exit 255 passes.
 */
#ifndef CONTROL_CLASSIFY
#define main original_control_main
#include "../../msc6_constructs/simple_control.c"
#undef main
#define CONTROL_CLASSIFY classify
#define CONTROL_SWITCH switch_fold
#define CONTROL_SUM sum_to
#endif

#ifndef CONTROL_INIT
#define CONTROL_INIT() ((void)0)
#endif

int main(void)
{
    int x;
    int expected;
    int half;

    CONTROL_INIT();
    x = -32767 - 1;
    for (;;) {
        expected = x < 0 ? -1 : (x == 0 ? 0 : (x <= 9 ? 1 : 2));
        if ((unsigned short)CONTROL_CLASSIFY(x) != (unsigned short)expected)
            return 1;

        /* The default arm subtracts five. Exclude signed overflow. */
        if (x >= -32763) {
            expected = x - 5;
            if (x == 0)
                expected = 10;
            if (x == 1 || x == 2)
                expected = x + 20;
            if (x == 3)
                expected = 6;
            if ((unsigned short)CONTROL_SWITCH(x) != (unsigned short)expected)
                return 2;
        }

        /* Sum of even indices minus the number of odd indices.
         * At 365 the original accumulator first exceeds signed 16 bits.
         */
        if (x <= 364) {
            half = x > 0 ? x / 2 : 0;
            expected = (x & 1) ? half * half : half * (half - 2);
            if ((unsigned short)CONTROL_SUM(x) != (unsigned short)expected)
                return 3;
        }

        if (x == 32767)
            break;
        ++x;
    }
    return 255;
}
