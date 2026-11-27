package app

import (
	"example.com/moda/core"
	aliasutil "example.com/aliascore/util"
)

func RunApp() int {
	return core.Compute(1) + aliasutil.Helper()
}
