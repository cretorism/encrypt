package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"

	"encrypt-platform/client-runtime/internal/spec"
)

func TestDecodeHeaderRejectsBadMagic(t *testing.T) {
	var buf [spec.FixedHeaderSize]byte
	copy(buf[0:8], "BADMAGIC")
	if _, err := DecodeHeader(buf); err == nil {
		t.Fatal("expected error for invalid magic header")
	}
}

func TestExtractSafeTarGzBlocksPathTraversal(t *testing.T) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	body := []byte("evil")
	_ = tw.WriteHeader(&tar.Header{
		Name:     "../../etc/cron.d/evil",
		Mode:     0644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gzw.Close()

	if err := ExtractSafeTarGz(&buf, t.TempDir()); err == nil {
		t.Fatal("expected traversal entry to be rejected")
	}
}

func TestExtractSafeTarGzExtractsValidFile(t *testing.T) {
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	body := []byte("<?php echo 'ok';")
	_ = tw.WriteHeader(&tar.Header{
		Name:     "public/index.php",
		Mode:     0644,
		Size:     int64(len(body)),
		Typeflag: tar.TypeReg,
	})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = gzw.Close()

	if err := ExtractSafeTarGz(&buf, t.TempDir()); err != nil {
		t.Fatalf("unexpected extraction error: %v", err)
	}
}
