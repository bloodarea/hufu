// Model path tests cover download path validation.
package resource

import "testing"

func TestModelDownloadPath(t *testing.T) {
	for driver, need := range map[string]string{
		"huggingface": "/org/Model-7B/resolve/main/data/model.gguf",
		"modelscope":  "/models/org/Model-7B/resolve/main/data/model.gguf",
	} {
		got, err := ModelDownloadPath(driver, "org/Model-7B", "main", "data/model.gguf")
		if err != nil || got != need {
			t.Fatalf("%s path=%q, err=%v", driver, got, err)
		}
		for _, method := range []string{"GET", "HEAD"} {
			repo, action, err := ResolveDriver("registry", driver, method, got, "")
			if err != nil || repo != "org/Model-7B" || action != ModelDownload {
				t.Fatalf("%s %s resolved (%s,%s,%v)", driver, method, repo, action, err)
			}
		}
		if _, _, err := ResolveDriver("registry", driver, "POST", got, ""); err == nil {
			t.Fatal("writes must not resolve")
		}
		if _, _, err := ResolveDriver("registry", driver, "GET", got, "download=true"); err == nil {
			t.Fatal("query parameters must not resolve")
		}
	}
}
