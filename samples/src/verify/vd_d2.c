/* Same basename util.o in directory d2: defines the same vd_shared symbol
 * (returns 2) plus a d2-only symbol. Distinct member-header offset from d1.
 */
int vd_shared(void) {
    return 2;
}

int vd_d2_only(void) {
    return 202;
}
