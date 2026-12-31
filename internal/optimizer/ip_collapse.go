package optimizer

import (
	"encoding/binary"
	"math/bits"
	"net/netip"
	"sort"
)

func CollapseIPv4(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	type interval struct {
		start, end uint32
	}
	ivs := make([]interval, 0, len(in))
	for _, p := range in {
		p = p.Masked()
		a4 := p.Addr().As4()
		start := binary.BigEndian.Uint32(a4[:])
		var end uint32
		if p.Bits() == 0 {
			start = 0
			end = ^uint32(0)
		} else {
			hostBits := uint(32 - p.Bits())
			mask := (uint32(1) << hostBits) - 1
			end = start | mask
		}
		ivs = append(ivs, interval{start: start, end: end})
	}

	sort.Slice(ivs, func(i, j int) bool {
		if ivs[i].start != ivs[j].start {
			return ivs[i].start < ivs[j].start
		}
		return ivs[i].end > ivs[j].end
	})

	merged := make([]interval, 0, len(ivs))
	cur := ivs[0]
	for _, iv := range ivs[1:] {
		if cur.end == ^uint32(0) || iv.start <= cur.end+1 {
			if iv.end > cur.end {
				cur.end = iv.end
			}
		} else {
			merged = append(merged, cur)
			cur = iv
		}
	}
	merged = append(merged, cur)

	out := make([]netip.Prefix, 0, len(merged))
	for _, iv := range merged {
		s := iv.start
		for {
			var maxStep uint
			if s == 0 {
				maxStep = 32
			} else {
				maxStep = uint(bits.TrailingZeros32(s))
			}
			rem := iv.end - s
			for maxStep > 0 {
				if maxStep == 32 {
					if rem == ^uint32(0) {
						break
					}
				} else if ((uint32(1) << maxStep) - 1) <= rem {
					break
				}
				maxStep--
			}

			var b [4]byte
			binary.BigEndian.PutUint32(b[:], s)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32-int(maxStep)))

			if maxStep == 32 {
				break
			}
			blockEnd := s + ((uint32(1) << maxStep) - 1)
			if blockEnd == iv.end {
				break
			}
			s = blockEnd + 1
		}
	}
	return out
}

type u128 struct {
	hi, lo uint64
}

func u128From16(b [16]byte) u128 {
	return u128{
		hi: binary.BigEndian.Uint64(b[0:8]),
		lo: binary.BigEndian.Uint64(b[8:16]),
	}
}

func (a u128) to16() [16]byte {
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], a.hi)
	binary.BigEndian.PutUint64(b[8:16], a.lo)
	return b
}

func (a u128) isMax() bool {
	return a.hi == ^uint64(0) && a.lo == ^uint64(0)
}

func (a u128) cmp(b u128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func (a u128) add1() u128 {
	lo, carry := bits.Add64(a.lo, 1, 0)
	return u128{hi: a.hi + carry, lo: lo}
}

func (a u128) sub(b u128) u128 {
	lo, borrow := bits.Sub64(a.lo, b.lo, 0)
	hi, _ := bits.Sub64(a.hi, b.hi, borrow)
	return u128{hi: hi, lo: lo}
}

func (a u128) or(b u128) u128 {
	return u128{hi: a.hi | b.hi, lo: a.lo | b.lo}
}

func (a u128) add(b u128) u128 {
	lo, carry := bits.Add64(a.lo, b.lo, 0)
	return u128{hi: a.hi + b.hi + carry, lo: lo}
}

func (a u128) trailingZeros() uint {
	if a.lo != 0 {
		return uint(bits.TrailingZeros64(a.lo))
	}
	if a.hi != 0 {
		return 64 + uint(bits.TrailingZeros64(a.hi))
	}
	return 128
}

func u128Mask(k uint) u128 {
	switch {
	case k == 0:
		return u128{}
	case k < 64:
		return u128{lo: (uint64(1) << k) - 1}
	case k == 64:
		return u128{lo: ^uint64(0)}
	case k < 128:
		return u128{hi: (uint64(1) << (k - 64)) - 1, lo: ^uint64(0)}
	default:
		return u128{hi: ^uint64(0), lo: ^uint64(0)}
	}
}

func CollapseIPv6(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	type interval struct {
		start, end u128
	}
	ivs := make([]interval, 0, len(in))
	for _, p := range in {
		p = p.Masked()
		start := u128From16(p.Addr().As16())
		var end u128
		if p.Bits() == 0 {
			start = u128{}
			end = u128{hi: ^uint64(0), lo: ^uint64(0)}
		} else {
			hostBits := uint(128 - p.Bits())
			end = start.or(u128Mask(hostBits))
		}
		ivs = append(ivs, interval{start: start, end: end})
	}

	sort.Slice(ivs, func(i, j int) bool {
		if c := ivs[i].start.cmp(ivs[j].start); c != 0 {
			return c < 0
		}
		return ivs[i].end.cmp(ivs[j].end) > 0
	})

	merged := make([]interval, 0, len(ivs))
	cur := ivs[0]
	for _, iv := range ivs[1:] {
		if cur.end.isMax() || iv.start.cmp(cur.end.add1()) <= 0 {
			if iv.end.cmp(cur.end) > 0 {
				cur.end = iv.end
			}
		} else {
			merged = append(merged, cur)
			cur = iv
		}
	}
	merged = append(merged, cur)

	out := make([]netip.Prefix, 0, len(merged))
	for _, iv := range merged {
		s := iv.start
		for {
			maxStep := s.trailingZeros()
			rem := iv.end.sub(s)
			for maxStep > 0 {
				if u128Mask(maxStep).cmp(rem) <= 0 {
					break
				}
				maxStep--
			}

			out = append(out, netip.PrefixFrom(netip.AddrFrom16(s.to16()), 128-int(maxStep)))

			if maxStep == 128 {
				break
			}
			blockEnd := s.add(u128Mask(maxStep))
			if blockEnd.cmp(iv.end) == 0 {
				break
			}
			s = blockEnd.add1()
		}
	}
	return out
}
