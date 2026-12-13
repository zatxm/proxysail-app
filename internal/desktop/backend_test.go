package desktop

import (
	"context"
	"fmt"
	"os"

	"github.com/zatxm/proxysail-app/internal/corebackend"
	"github.com/zatxm/proxysail-app/internal/coreipc"
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == "--proxysail-core" {
		if err := corebackend.Run(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	path := os.Getenv("PROXYSAIL_CORE_TEST_BINARY")
	if path == "" {
		var err error
		path, err = os.Executable()
		if err != nil {
			panic(err)
		}
	}
	coreipc.SetBackendExecutable(path)
}
