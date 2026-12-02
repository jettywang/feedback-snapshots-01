/*
 * Local static-analysis sample for Mach-O signature-coverage review.
 * This program is compiled only; it is never executed by the analysis.
 * The distinctive string is a byte marker for independent diff reads.
 */
#include <stdio.h>

int main(void) {
    puts("sig-review-sample marker: approved-load-record baseline 2026-12-03");
    return 0;
}
