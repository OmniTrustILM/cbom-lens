package cdxprops

import (
	"fmt"

	"github.com/OmniTrustILM/cbom-lens/internal/model"
)

var ssl2CipherNames = map[uint32]string{
	0x010080: "SSL2_RC4_128_WITH_MD5",
	0x020080: "SSL2_RC4_128_EXPORT40_WITH_MD5",
	0x030080: "SSL2_RC2_128_CBC_WITH_MD5",
	0x040080: "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5",
	0x050080: "SSL2_IDEA_128_CBC_WITH_MD5",
	0x060040: "SSL2_DES_64_CBC_WITH_MD5",
	0x0700c0: "SSL2_DES_192_EDE3_CBC_WITH_MD5",
	0x080080: "SSL2_RC4_64_WITH_MD5",
}

var tlsCipherNames = func() map[CipherSuiteCode]string {
	names := make(map[CipherSuiteCode]string, len(toCipherSuiteCode))
	for name, id := range toCipherSuiteCode {
		names[id] = name
	}
	return names
}()

// SSLWireCipher retains the complete two-byte SSLv3 or three-byte SSLv2 code.
func SSLWireCipher(id uint32) model.SSLCipher {
	identifiers := []string{fmt.Sprintf("0x%02X", byte(id>>8)), fmt.Sprintf("0x%02X", byte(id))}
	if id > 0xffff {
		name := ssl2CipherNames[id]
		if name == "" {
			name = fmt.Sprintf("0x%06X", id)
		}
		return model.SSLCipher{Name: name, Identifiers: append([]string{fmt.Sprintf("0x%02X", byte(id>>16))}, identifiers...)}
	}
	name := tlsCipherNames[CipherSuiteCode(id)]
	if name == "" {
		name = fmt.Sprintf("0x%04X", id)
	}
	return model.SSLCipher{Name: name, Identifiers: identifiers}
}
