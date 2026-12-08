/* Member for the index-corruption fixture: the GNU index entry for
 * idx_target_sym is byte-patched to a bogus member-header offset.
 */
int idx_target_sym(void) {
    return 1;
}
