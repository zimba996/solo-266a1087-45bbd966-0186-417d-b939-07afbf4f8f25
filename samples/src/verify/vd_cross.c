/* Member for the symbol-table-crosses-member-boundary fixture: the fixture
 * tool inflates the .symtab sh_size field past the ar member boundary.
 */
int cross_sym(void) {
    return 3;
}
