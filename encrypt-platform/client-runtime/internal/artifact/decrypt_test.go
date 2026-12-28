package artifact

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"strings"
	"testing"

	"encrypt-platform/client-runtime/internal/spec"
)

type tarItem struct {
	name     string
	linkname string
	typeflag byte
	body     []byte
}

func buildTarGz(t *testing.T, items []tarItem) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	for _, it := range items {
		tf := it.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     it.name,
			Linkname: it.linkname,
			Mode:     0644,
			Typeflag: tf,
			Size:     int64(len(it.body)),
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %s: %v", it.name, err)
		}
		if len(it.body) > 0 && (tf == tar.TypeReg || tf == tar.TypeRegA) {
			if _, err := tw.Write(it.body); err != nil {
				t.Fatalf("write tar body %s: %v", it.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected partial extraction cleanup to leave %s empty, found %d entries", dir, len(entries))
	}
}

func TestDecodeHeaderRejectsBadMagic(t *testing.T) {
	var buf [spec.FixedHeaderSize]byte
	copy(buf[0:8], "BADMAGIC")
	if _, err := DecodeHeader(buf); err == nil {
		t.Fatal("expected error for invalid magic header")
	}
}

func TestExtractSafeTarGzBlocksPathTraversal(t *testing.T) {
	buf := buildTarGz(t, []tarItem{
		{name: "../../etc/cron.d/evil", body: []byte("evil")},
	})
	dest := t.TempDir()
	if err := ExtractSafeTarGz(buf, dest); err == nil {
		t.Fatal("expected traversal entry to be rejected")
	}
	assertDirEmpty(t, dest)
}

func TestExtractSafeTarGzExtractsValidFile(t *testing.T) {
	buf := buildTarGz(t, []tarItem{
		{name: "public/index.php", body: []byte("<?php echo 'ok';")},
	})
	if err := ExtractSafeTarGz(buf, t.TempDir()); err != nil {
		t.Fatalf("unexpected extraction error: %v", err)
	}
}

func TestExtractSafeTarGzLimitsAndCleanup(t *testing.T) {
	t.Run("oversized compressed archive rejected", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "a.txt", body: bytes.Repeat([]byte("A"), 2048)},
		})
		dest := t.TempDir()
		limits := DefaultExtractLimits()
		limits.MaxArchiveBytes = 16
		if err := ExtractSafeTarGzWithLimits(buf, dest, limits); err == nil {
			t.Fatal("expected oversized compressed archive to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("oversized individual file rejected and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "first.txt", body: []byte("ok")},
			{name: "big.bin", body: bytes.Repeat([]byte("X"), 512)},
		})
		dest := t.TempDir()
		limits := DefaultExtractLimits()
		limits.MaxFileBytes = 128
		if err := ExtractSafeTarGzWithLimits(buf, dest, limits); err == nil {
			t.Fatal("expected oversized file to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("oversized expanded total rejected and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "one.bin", body: bytes.Repeat([]byte("1"), 100)},
			{name: "two.bin", body: bytes.Repeat([]byte("2"), 100)},
		})
		dest := t.TempDir()
		limits := DefaultExtractLimits()
		limits.MaxExpandedBytes = 150
		if err := ExtractSafeTarGzWithLimits(buf, dest, limits); err == nil {
			t.Fatal("expected total expanded size violation to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("excessive entry count rejected and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "a.txt", body: []byte("1")},
			{name: "b.txt", body: []byte("2")},
			{name: "c.txt", body: []byte("3")},
		})
		dest := t.TempDir()
		limits := DefaultExtractLimits()
		limits.MaxEntryCount = 2
		if err := ExtractSafeTarGzWithLimits(buf, dest, limits); err == nil {
			t.Fatal("expected entry count violation to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("excessive path length and depth rejected", func(t *testing.T) {
		longPath := strings.Repeat("a", 80) + ".txt"
		bufLen := buildTarGz(t, []tarItem{{name: longPath, body: []byte("x")}})
		limits := DefaultExtractLimits()
		limits.MaxPathLength = 40
		if err := ExtractSafeTarGzWithLimits(bufLen, t.TempDir(), limits); err == nil {
			t.Fatal("expected excessive path length to be rejected")
		}

		deepPath := "a/b/c/d/e/f/file.txt"
		bufDepth := buildTarGz(t, []tarItem{{name: deepPath, body: []byte("x")}})
		limits = DefaultExtractLimits()
		limits.MaxPathDepth = 3
		if err := ExtractSafeTarGzWithLimits(bufDepth, t.TempDir(), limits); err == nil {
			t.Fatal("expected excessive path depth to be rejected")
		}
	})

	t.Run("duplicate entry path rejected and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "app/file.php", body: []byte("v1")},
			{name: "./app/file.php", body: []byte("v2")},
		})
		dest := t.TempDir()
		if err := ExtractSafeTarGz(buf, dest); err == nil {
			t.Fatal("expected duplicate entry path to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("hardlink rejected and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "good.txt", body: []byte("ok")},
			{name: "link.txt", linkname: "good.txt", typeflag: tar.TypeLink},
		})
		dest := t.TempDir()
		if err := ExtractSafeTarGz(buf, dest); err == nil {
			t.Fatal("expected hardlink entry to be rejected")
		}
		assertDirEmpty(t, dest)
	})

	t.Run("symlink rejected by default policy and cleaned up", func(t *testing.T) {
		buf := buildTarGz(t, []tarItem{
			{name: "good.txt", body: []byte("ok")},
			{name: "sym.txt", linkname: "good.txt", typeflag: tar.TypeSymlink},
		})
		dest := t.TempDir()
		if err := ExtractSafeTarGz(buf, dest); err == nil {
			t.Fatal("expected symlink entry to be rejected under default policy")
		}
		assertDirEmpty(t, dest)
	})
}
