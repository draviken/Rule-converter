package parser

import (
	"fmt"
	"strings"
)

const (
	pcBase        = 36
	pcTmin        = 1
	pcTmax        = 26
	pcSkew        = 38
	pcDamp        = 700
	pcInitialBias = 72
	pcInitialN    = 128
)

func toASCIILabel(label string) (string, error) {
	isASCII := true
	for i := 0; i < len(label); i++ {
		if label[i] >= 0x80 {
			isASCII = false
			break
		}
	}
	if isASCII {
		return label, nil
	}
	encoded, err := punycodeEncode(label)
	if err != nil {
		return "", err
	}
	return "xn--" + encoded, nil
}

func punycodeEncode(input string) (string, error) {
	runes := []rune(input)
	var out strings.Builder

	basicCount := 0
	for _, r := range runes {
		if r < 0x80 {
			out.WriteByte(byte(r))
			basicCount++
		}
	}
	if basicCount > 0 {
		out.WriteByte('-')
	}

	handled := basicCount
	n := pcInitialN
	delta := 0
	bias := pcInitialBias

	for handled < len(runes) {
		m := int(^uint(0) >> 1)
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m-n > (int(^uint(0)>>1)-delta)/(handled+1) {
			return "", fmt.Errorf("punycode overflow")
		}
		delta += (m - n) * (handled + 1)
		n = m

		for _, r := range runes {
			if int(r) < n {
				delta++
				if delta == 0 {
					return "", fmt.Errorf("punycode overflow")
				}
			}
			if int(r) == n {
				q := delta
				for k := pcBase; ; k += pcBase {
					t := k - bias
					if t < pcTmin {
						t = pcTmin
					} else if t > pcTmax {
						t = pcTmax
					}
					if q < t {
						break
					}
					out.WriteByte(encodeDigit(t + (q-t)%(pcBase-t)))
					q = (q - t) / (pcBase - t)
				}
				out.WriteByte(encodeDigit(q))
				bias = adaptBias(delta, handled+1, handled == basicCount)
				delta = 0
				handled++
			}
		}
		delta++
		n++
	}
	return out.String(), nil
}

func encodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func adaptBias(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= pcDamp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((pcBase-pcTmin)*pcTmax)/2 {
		delta /= pcBase - pcTmin
		k += pcBase
	}
	return k + (pcBase-pcTmin+1)*delta/(delta+pcSkew)
}
