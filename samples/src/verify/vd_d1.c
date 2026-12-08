/* Same basename util.o in directory d1: defines the shared query symbol
 * vd_shared (returns 1) plus a d1-only symbol. GNU ar stores fat-archive
 * members by basename, so this record and d2/util.o are both named "util.o"
 * and can only be told apart by their member-header offset.
 */
int vd_shared(void) {
    return 1;
}

int vd_d1_only(void) {
    return 101;
}
