package main

import (
    "crypto/md5"
    "crypto/rc4"
    "crypto/sha256"
)

func legacyHash(data []byte) [16]byte {
    return md5.Sum(data)
}

func streamCipher(key []byte) {
    c, _ := rc4.NewCipher(key)
    _ = c
}

func modernHash(data []byte) [32]byte {
    return sha256.Sum256(data)
}
