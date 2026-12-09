//go:build darwin

package pkg

import (
	"os"

	"golang.org/x/sys/unix"
)

// rendreVisible retire le drapeau « caché » (UF_HIDDEN) du temporaire avant
// qu'il prenne son nom définitif.
//
// Le temporaire s'appelle « .chto-tmp-* » : un nom à point, caché pour qu'un
// fichier à moitié écrit n'apparaisse pas dans le Finder. Mais sur certains
// volumes, macOS ne s'en tient pas au nom : il pose aussi le drapeau
// UF_HIDDEN (l'attribut « caché » d'exFAT, FAT ou SMB y correspond), et ce
// drapeau survit au renommage. Le chiffré sortait alors sous un nom normal,
// « rapport.txt.chto », mais invisible dans le Finder.
//
// Au mieux : un volume qui refuse chflags garde le drapeau, et le fichier
// reste complet et valide. Coût : un fstat par sortie, plus un fchflags
// seulement quand le drapeau est posé, jamais un appel par fichier extrait.
func rendreVisible(f *os.File) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return
	}
	if st.Flags&unix.UF_HIDDEN == 0 {
		return
	}
	_ = unix.Fchflags(int(f.Fd()), int(st.Flags&^unix.UF_HIDDEN))
}
