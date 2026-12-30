// Managed model downloads use the pinned Hufu tunnel. Explicit public downloads use no credentials.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/bloodarea/hufu/internal/bridge"
	"github.com/bloodarea/hufu/internal/identity"
	"github.com/bloodarea/hufu/internal/resource"
	"github.com/spf13/cobra"
)

func newModelCommand(cfg *clientConfig) *cobra.Command {
	group := &cobra.Command{Use: "model", Short: "Work with managed model repositories"}
	var provider, driver, repo, revision, file, out string
	var publicDirect bool
	var expectedSHA256 string
	var expectedSize int64
	download := &cobra.Command{
		Use: "download", Short: "Download one managed or public model file", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if out == "" {
				return errors.New("--out must not be empty")
			}
			if publicDirect {
				if cmd.Flags().Changed("provider") {
					return errors.New("--public-direct cannot be combined with --provider")
				}
			} else if !validProviderID(provider) {
				return errors.New("managed downloads require a valid --provider")
			}
			if driver != "huggingface" && driver != "modelscope" {
				return errors.New("--driver must be huggingface or modelscope")
			}
			if !cmd.Flags().Changed("revision") {
				revision = "main"
				if driver == "modelscope" {
					revision = "master"
				}
			}
			path, err := resource.ModelDownloadPath(driver, repo, revision, file)
			if err != nil {
				return errors.New("invalid model repository, revision, or file path")
			}
			verification := modelVerification{size: expectedSize}
			if cmd.Flags().Changed("size") && (expectedSize < 0 || expectedSize == math.MaxInt64) {
				return errors.New("--size must be a nonnegative byte count below the maximum integer")
			}
			if cmd.Flags().Changed("sha256") {
				digest, err := hex.DecodeString(expectedSHA256)
				if err != nil || len(digest) != sha256.Size {
					return errors.New("--sha256 must be a 64-character hexadecimal digest")
				}
				verification.digest = digest
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			if publicDirect {
				n, err := downloadModelVerified(ctx, publicModelForwarder{driver: driver, repo: repo, file: file}, "", path, out, verification)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Downloaded %d public bytes directly\n", n)
				return err
			}
			dialCtx, cancel := cfg.controlContext(ctx)
			session, err := cfg.connect(dialCtx, false)
			cancel()
			if err != nil {
				return err
			}
			defer session.Close()
			n, err := downloadModelVerified(ctx, tunnelForwarder{session: session}, provider, path, out, verification)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Downloaded %d bytes\n", n)
			return err
		},
	}
	flags := download.Flags()
	flags.StringVar(&provider, "provider", "", "managed provider ID (required unless --public-direct)")
	flags.BoolVar(&publicDirect, "public-direct", false, "download a public file anonymously, without connecting to Hufu")
	flags.StringVar(&driver, "driver", "", "huggingface or modelscope")
	flags.StringVar(&repo, "repo", "", "model repository in owner/repo form")
	flags.StringVar(&revision, "revision", "", "repository revision (default: main for Hugging Face, master for ModelScope)")
	flags.StringVar(&file, "file", "", "path within the repository")
	flags.StringVar(&out, "out", "", "new output file (will not overwrite)")
	flags.StringVar(&expectedSHA256, "sha256", "", "verify the file against a trusted SHA-256 digest")
	flags.Int64Var(&expectedSize, "size", -1, "require the exact file size in bytes")
	for _, name := range []string{"driver", "repo", "file", "out"} {
		_ = download.MarkFlagRequired(name)
	}
	group.AddCommand(download)
	return group
}

func downloadModel(ctx context.Context, proxy bridge.UpstreamForwarder, provider, path, out string) (int64, error) {
	return downloadModelVerified(ctx, proxy, provider, path, out, modelVerification{size: -1})
}

type modelVerification struct {
	size   int64 // -1 means unspecified; zero is a valid size
	digest []byte
}

func downloadModelVerified(ctx context.Context, proxy bridge.UpstreamForwarder, provider, path, out string, verify modelVerification) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	if err != nil {
		return 0, errors.New("invalid model download request")
	}
	req.Header.Set("Accept-Encoding", "identity")
	dst, err := identity.CreateOwnerOnlyFile(out)
	if err != nil {
		return 0, errors.New("cannot create output file; existing files are not overwritten")
	}
	complete := false
	defer func() {
		_ = dst.Close()
		if !complete {
			_ = os.Remove(out)
		}
	}()

	resp, err := proxy.Forward(ctx, provider, req)
	if err != nil || resp == nil || resp.Body == nil {
		return 0, errors.New("model download connection unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("model download failed: HTTP %d", resp.StatusCode)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && encoding != "identity" {
		return 0, errors.New("model download returned an unsupported content encoding")
	}
	if verify.size >= 0 && resp.ContentLength >= 0 && resp.ContentLength != verify.size {
		return 0, errors.New("model download size does not match expected bytes")
	}
	reader := io.Reader(resp.Body)
	if verify.size >= 0 {
		reader = io.LimitReader(reader, verify.size+1)
	}
	writer := io.Writer(dst)
	var hasher hash.Hash
	if verify.digest != nil {
		hasher = sha256.New()
		writer = io.MultiWriter(dst, hasher)
	}
	n, err := io.Copy(writer, reader)
	if verify.size >= 0 && n != verify.size {
		return 0, errors.New("model download size does not match expected bytes")
	}
	if err != nil || (resp.ContentLength >= 0 && n != resp.ContentLength) || ctx.Err() != nil {
		return 0, errors.New("model download did not complete")
	}
	if hasher != nil && !bytes.Equal(hasher.Sum(nil), verify.digest) {
		return 0, errors.New("model download SHA-256 does not match expected digest")
	}
	if dst.Close() != nil {
		return 0, errors.New("cannot close model output file")
	}
	complete = true
	return n, nil
}
