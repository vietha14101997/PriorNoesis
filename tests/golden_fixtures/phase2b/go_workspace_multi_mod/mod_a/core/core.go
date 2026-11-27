package core

func Compute(x int) int {
	return x + 1
}

type DiamondA struct{}

func (a *DiamondA) Tag() string {
	return "A"
}

type DiamondB struct {
	DiamondA
}

type DiamondC struct {
	DiamondA
}

type DiamondD struct {
	DiamondB
	DiamondC
}

func UseDiamond(d *DiamondD) string {
	_ = Compute(0)
	return d.Tag()
}
