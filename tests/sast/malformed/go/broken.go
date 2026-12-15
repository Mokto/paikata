package broken

import "crypto/md5"

var SENTINEL = []int{1, 2

func Sum(b []byte) [16]byte { return md5.Sum(b) }
