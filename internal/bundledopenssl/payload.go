//go:build bundledopenssl

package bundledopenssl

import _ "embed"

//go:embed payload/openssl.bin
var executable []byte

//go:embed payload/LICENSE.txt
var license []byte
