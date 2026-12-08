/* Second member of the truncation fixture: the archive is byte-cut inside
 * this member's payload, so its ELF tables cannot be fully read.
 */
int trunc_lost_sym(void) {
    return 2;
}
