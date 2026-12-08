/* Headline symbol for the large-debug-section budget demo.
 * Compiled with -g so real DWARF sections are present; the build script then
 * attaches a multi-MB .debug_demo_bulk section with objcopy to simulate a
 * firmware object whose debug info dwarfs its symbol tables.
 */
int vd_big_helper(int x) {
    return x + 1;
}

int vd_big_symbol(void) {
    return vd_big_helper(41);  /* 42 */
}
