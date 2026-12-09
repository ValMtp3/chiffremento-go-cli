//go:build darwin

package pkg

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestSortieVisibleMalgreTemporaireCache : un temporaire marqué caché par le
// volume (UF_HIDDEN) ne doit pas donner un chiffré invisible dans le Finder.
// Le drapeau est posé à la main, comme le ferait un volume exFAT ou SMB.
func TestSortieVisibleMalgreTemporaireCache(t *testing.T) {
	dir := t.TempDir()
	for _, cas := range []struct {
		nom    string
		ecrire func(dest string) (temp string, commit func() error)
	}{
		{"fichier", func(dest string) (string, func() error) {
			a, err := newAtomicFile(dest, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.cleanup)
			if _, err := a.f.Write([]byte("chiffré")); err != nil {
				t.Fatal(err)
			}
			return a.f.Name(), a.commit
		}},
		{"dossier", func(dest string) (string, func() error) {
			a, err := newAtomicDir(dest)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(a.cleanup)
			return a.path, a.commit
		}},
	} {
		t.Run(cas.nom, func(t *testing.T) {
			dest := filepath.Join(dir, "rapport-"+cas.nom+".chto")
			temp, commit := cas.ecrire(dest)
			if err := unix.Chflags(temp, unix.UF_HIDDEN); err != nil {
				t.Skipf("chflags indisponible sur ce volume : %v", err)
			}
			if err := commit(); err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Stat(dest, &st); err != nil {
				t.Fatal(err)
			}
			if st.Flags&unix.UF_HIDDEN != 0 {
				t.Errorf("%s est sorti caché (flags %#x)", dest, st.Flags)
			}
		})
	}
}
