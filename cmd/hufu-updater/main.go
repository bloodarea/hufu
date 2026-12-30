// hufu-updater is the separate local release helper; it never receives credentials.
package main

import (
	"fmt"
	"github.com/bloodarea/hufu/internal/update"
	"os"
)

func main() {
	if err := update.Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Hufu update failed; see update result.")
		os.Exit(1)
	}
}
