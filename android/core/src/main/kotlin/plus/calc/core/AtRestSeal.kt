package plus.calc.core

/**
 * Optional outer layer for the vault's small, rewritten files (`slots.bin`, `index.*.bin`).
 *
 * Why: those files are replaced by write-new-then-rename, so older versions can linger in free
 * flash blocks. An old index still holds the keys of photos you deleted; an old `slots.bin` still
 * opens with a PIN you changed; and an attacker who can write the vault dir can put an old index
 * back (rollback). An implementation that seals each write under a NEW key and destroys the
 * previous key once the new file is in place makes every older copy undecryptable.
 *
 * Contract for implementations:
 * - [seal] encrypts under a fresh key generation for [name] and binds [name] into the ciphertext.
 * - [open] throws [AuthenticationException] if the key for that generation is gone or the bytes
 *   don't verify. It must never accept an unsealed file.
 * - [retire] is called after [sealed] is durably in place and destroys every older generation
 *   for [name].
 */
interface AtRestSeal {
    fun seal(name: String, plain: ByteArray): ByteArray
    fun open(name: String, sealed: ByteArray): ByteArray
    fun retire(name: String, sealed: ByteArray)

    /** No outer layer: the files are stored exactly as the container spec describes. */
    object None : AtRestSeal {
        override fun seal(name: String, plain: ByteArray) = plain
        override fun open(name: String, sealed: ByteArray) = sealed
        override fun retire(name: String, sealed: ByteArray) {}
    }
}
