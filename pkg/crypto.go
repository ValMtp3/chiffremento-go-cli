package pkg

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/minio/sio"
)

// ErrDestinationExistante signale qu'un fichier occupe déjà la destination.
//
// pkg ne parle pas de drapeaux : c'est à l'appelant de dire comment passer
// outre. Le CLI ajoute « relance avec -force », l'interface guidée pose la
// question. Faire citer -force par la bibliothèque produisait un conseil que
// la TUI ne pouvait de toute façon jamais afficher.
var ErrDestinationExistante = errors.New("la destination existe déjà")

// Options regroupe les réglages d'une opération. Elle remplace la série de
// booléens positionnels de la v1, où -chacha et -parano pouvaient se
// contredire sans que personne ne le signale.
type Options struct {
	// Algo vaut AlgoAES, AlgoChaCha ou AlgoCascade. Zéro équivaut à AlgoAES.
	// Ignoré au déchiffrement : l'algorithme est lu dans l'en-tête du fichier.
	Algo byte

	// Comp vaut CompNone ou CompZstd. CompGzip est refusé : il n'est plus
	// produit, seulement relu. Ignoré au déchiffrement, où l'algorithme est lu
	// dans l'en-tête du fichier.
	Comp byte

	// Pad masque la taille réelle du clair en insérant du remplissage jusqu'au
	// palier supérieur (voir pad.go). Exige une taille d'entrée connue et
	// s'exclut avec la compression. Ignoré au déchiffrement.
	Pad bool

	// PadProfile règle la largeur du palier — donc combien de fichiers sortent
	// à la même taille, et ce que ça coûte en disque. Vide vaut PadStandard.
	// Sans effet si Pad est faux, et rien n'en est écrit dans le fichier : le
	// déchiffrement lit la longueur du remplissage, pas la règle qui l'a
	// choisie.
	PadProfile PadProfile

	// KDF choisit le coût de la dérivation de clé. Le profil vide vaut
	// KDFStandard. Ignoré au déchiffrement : les paramètres réels sont lus dans
	// l'en-tête du fichier.
	KDF KDFProfile

	// Force autorise l'écrasement d'une destination existante. Sans lui, une
	// écriture qui trouverait déjà un fichier à la destination échoue avant
	// d'avoir rien produit. C'est le seul champ pris en compte des deux côtés :
	// écraser par mégarde le clair d'origine au chiffrement, ou un fichier
	// homonyme au déchiffrement, coûte la même chose.
	//
	// Sans effet sur l'extraction d'un dossier, qui refuse toujours une
	// destination existante : la remplacer voudrait dire supprimer une
	// arborescence entière, ce qui n'est pas à la portée d'un drapeau.
	Force bool

	// Metadata décide si le nom d'origine et la date de modification sont
	// conservés dans le chiffré. Sans effet sur un dossier, dont la charge utile
	// est un tar qui les porte déjà. Ignoré au déchiffrement.
	Metadata MetadataMode

	// Progress, si non nil, est appelé au fil de la copie avec le nombre
	// d'octets d'entrée déjà traités et la taille totale de l'entrée. Un total
	// nul signifie « taille inconnue » — c'est le cas d'une entrée lue sur un
	// flux.
	Progress func(done, total int64)
}

// validate attrape les combinaisons impossibles avant d'écrire quoi que ce soit.
func (o Options) validate() error {
	if err := validateCompWrite(o.Comp); err != nil {
		return err
	}
	if o.Pad && o.Comp != CompNone {
		return errors.New("le remplissage et la compression s'excluent : la taille d'un fichier compressé dépend de la compressibilité du contenu, que le remplissage ne masque pas")
	}
	return nil
}

// --- Écriture atomique -------------------------------------------------

// atomicFile écrit dans un temporaire du même répertoire et ne bascule sur la
// destination qu'une fois l'opération entièrement réussie.
//
// C'est ce qui empêche le scénario le plus destructeur de la v1 : os.Create
// tronquait la cible avant la moindre vérification, donc déchiffrer un .chto
// corrompu vers `doc.pdf` détruisait `doc.pdf`. Ça évite aussi de laisser sur
// le disque du clair non authentifié quand un fichier s'avère falsifié en
// cours de route.
type atomicFile struct {
	f         *os.File
	dest      string
	committed bool
}

// Registre des temporaires en cours d'écriture. Un defer ne s'exécute pas
// quand le processus reçoit SIGINT : sans ce registre, un Ctrl+C laisserait
// un .chto-tmp-* orphelin dans le répertoire de l'utilisateur.
var (
	pendingMu sync.Mutex
	// La valeur porte le descripteur quand il en existe un : Windows refuse de
	// supprimer un fichier encore ouvert, il faut donc le fermer d'abord. Elle
	// est nil pour les répertoires temporaires d'extraction.
	pending = map[string]*os.File{}

	// fermes : FermerTemporaires est passé, le processus va sortir. Écrit
	// sous pendingMu ; atomique pour rester lisible sans verrou.
	fermes atomic.Bool

	// extraitOuvert : le fichier que l'extraction est en train d'écrire, sous
	// pendingMu. Le nettoyage le ferme avant de supprimer le dossier
	// temporaire : Windows refuse de supprimer un fichier ouvert, et le
	// dossier resterait avec son clair. Une seule extraction à la fois
	// (une opération par processus).
	extraitOuvert *os.File
)

// FermerTemporaires nettoie les temporaires pour de bon, juste avant la
// sortie du processus (Ctrl+C, signal). RemoveAll et non Remove : une
// extraction de dossier travaille dans un répertoire temporaire. L'opération interrompue tourne encore
// dans sa goroutine jusqu'à os.Exit : désormais elle ne peut plus rien créer
// (errNettoye), un temporaire qu'elle enregistrerait est supprimé aussitôt, et
// l'extraction s'arrête à l'entrée suivante. Sans ça, l'entrée suivante
// recréait le dossier temporaire supprimé et y écrivait du clair, que rien ne
// nettoyait plus.
func FermerTemporaires() {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	fermes.Store(true)
	nettoyerRegistre()
}

// nettoyerRegistre s'appelle sous pendingMu.
func nettoyerRegistre() {
	// Fermer un fichier pendant qu'une autre goroutine y écrit est sûr en
	// Go : l'écriture suivante échoue, et l'extraction s'arrête.
	if extraitOuvert != nil {
		extraitOuvert.Close()
		extraitOuvert = nil
	}
	for p, f := range pending {
		if f != nil {
			f.Close()
		}
		supprimerAvecNouvelEssai(p)
		delete(pending, p)
	}
}

// supprimerTout est os.RemoveAll ; les tests simulent un échec.
var supprimerTout = os.RemoveAll

// delaiNouvelEssai : sous Windows, un fichier qu'on vient de fermer peut
// rester verrouillé un court instant (antivirus, indexation, écriture d'une
// autre goroutine pas encore retombée). Un seul nouvel essai, après ce délai
// borné : le nettoyage précède la sortie du processus, il ne doit pas
// l'arrêter longtemps.
const delaiNouvelEssai = 30 * time.Millisecond

// supprimerAvecNouvelEssai supprime p, et réessaie une fois si ça échoue.
// Un second échec est abandonné : il n'y a plus personne à qui le dire.
func supprimerAvecNouvelEssai(p string) {
	if supprimerTout(p) == nil {
		return
	}
	time.Sleep(delaiNouvelEssai)
	_ = supprimerTout(p)
}

func trackTemp(p string) error { return trackTempFile(p, nil) }

// trackTempFile enregistre un temporaire. Après FermerTemporaires, il est
// supprimé sur-le-champ et errNettoye est rendu : l'appelant s'arrête.
func trackTempFile(p string, f *os.File) error {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if fermes.Load() {
		if f != nil {
			f.Close()
		}
		os.RemoveAll(p)
		return errNettoye
	}
	pending[p] = f
	return nil
}

// sortirDuRegistre retire un temporaire du registre parce qu'il devient un
// fichier à garder (la sauvegarde d'en-tête de passwd). Refusé s'il a déjà
// été nettoyé : l'appelant ne doit pas continuer sans lui.
func sortirDuRegistre(p string) error {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if _, suivi := pending[p]; !suivi {
		return errNettoye
	}
	delete(pending, p)
	return nil
}

// suivreExtrait note le fichier d'extraction ouvert ; à appeler sous pendingMu
// (depuis creer, dans dansLeTemporaire).
func suivreExtrait(f *os.File) { extraitOuvert = f }

// oublierExtrait retire f du suivi une fois fermé par l'extraction.
func oublierExtrait(f *os.File) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if extraitOuvert == f {
		extraitOuvert = nil
	}
}

// dansLeTemporaire exécute creer (création de dossiers ou de fichiers dans
// un temporaire d'extraction) sous le verrou du registre, sauf après
// FermerTemporaires : soit la fermeture passe avant et rien n'est créé, soit
// la création passe avant et la fermeture la supprime avec le reste. Le
// verrou n'est tenu que le temps des appels de création, jamais pendant la
// copie des données.
func dansLeTemporaire(creer func() error) error {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if fermes.Load() {
		return errNettoye
	}
	return creer()
}

func untrackTemp(p string) {
	pendingMu.Lock()
	delete(pending, p)
	pendingMu.Unlock()
}

// errNettoye : les temporaires ont été nettoyés par une interruption
// (FermerTemporaires sur Ctrl+C ou signal) avant que
// l'opération ait fini : création refusée, extraction arrêtée, bascule
// refusée. L'opération est abandonnée, la destination reste intacte.
var errNettoye = errors.New("opération interrompue : le temporaire a été nettoyé")

// basculer renomme le temporaire sur la destination, seulement s'il est encore
// suivi, et le sort du registre. Le tout sous le verrou du registre : soit
// FermerTemporaires passe avant et le renommage est refusé, soit la bascule
// passe avant et il n'y a plus rien à nettoyer. Sans ce verrou, une opération
// qui finit pendant le nettoyage pouvait installer un dossier recréé à moitié
// par l'extraction (MkdirAll refait les parents supprimés).
func basculer(temp, dest string) error {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	if _, suivi := pending[temp]; !suivi {
		return errNettoye
	}
	if err := os.Rename(temp, dest); err != nil {
		return fmt.Errorf("renommage vers %s: %w", dest, err)
	}
	delete(pending, temp)
	return nil
}

// newAtomicFile prépare l'écriture de dest. Sauf force, une destination qui
// existe déjà est refusée : le rename final la remplacerait sans retour
// possible, et c'est exactement le scénario que l'écriture atomique était censée
// écarter — déchiffrer `doc.pdf.chto` à côté d'un `doc.pdf` sans rapport
// détruisait ce dernier en silence.
func newAtomicFile(dest string, force bool) (*atomicFile, error) {
	if !force {
		// Seule l'absence franche autorise à continuer. Un EACCES sur le
		// répertoire parent fait échouer le Lstat, et le test « err == nil »
		// seul le lisait « rien à cet emplacement » : la garde sautait
		// précisément là où le disque refusait de répondre.
		if _, err := os.Lstat(dest); err == nil {
			return nil, fmt.Errorf("%w : %s", ErrDestinationExistante, dest)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("vérification de %s: %w", dest, err)
		}
	}
	dir := filepath.Dir(dest)
	f, err := os.CreateTemp(dir, ".chto-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("création du fichier temporaire: %w", err)
	}
	// CreateTemp crée déjà en 0600 ; on le verrouille explicitement pour ne pas
	// dépendre de l'umask, et parce que la sortie déchiffrée est un secret.
	if err := f.Chmod(0600); err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, fmt.Errorf("permissions du fichier temporaire: %w", err)
	}
	if err := trackTempFile(f.Name(), f); err != nil {
		return nil, err
	}
	return &atomicFile{f: f, dest: dest}, nil
}

// commit force l'écriture sur disque puis renomme. Après un commit réussi, la
// destination contient un fichier complet ou n'a pas été touchée du tout.
func (a *atomicFile) commit() error {
	if err := a.f.Sync(); err != nil {
		return fmt.Errorf("synchronisation sur disque: %w", err)
	}
	// Le nom à point du temporaire a pu valoir à celui-ci le drapeau « caché »
	// de macOS, qui survivrait au renommage (visible_darwin.go).
	rendreVisible(a.f)
	if err := a.f.Close(); err != nil {
		return fmt.Errorf("fermeture du fichier temporaire: %w", err)
	}
	if err := basculer(a.f.Name(), a.dest); err != nil {
		return err
	}
	a.committed = true

	// Le rename doit être rendu durable lui aussi : les données sont sur le
	// disque après le Sync, mais l'entrée de répertoire ne l'est pas forcément.
	// Une coupure de courant juste après pourrait laisser la destination
	// absente.
	syncDir(filepath.Dir(a.dest))
	return nil
}

// syncDir rend durables les entrées d'un répertoire (créations, renommages).
// Best effort : tous les systèmes ne permettent pas de synchroniser un
// répertoire (Windows), et l'échec ici n'invalide pas une écriture dont le
// contenu est déjà synchronisé.
func syncDir(path string) {
	if dir, err := os.Open(path); err == nil {
		dir.Sync()
		dir.Close()
	}
}

// cleanup s'appelle en defer : sans commit, le temporaire disparaît.
func (a *atomicFile) cleanup() {
	if a.committed {
		return
	}
	a.f.Close()
	os.Remove(a.f.Name())
	untrackTemp(a.f.Name())
}

// atomicDir est le pendant d'atomicFile pour l'extraction d'un dossier :
// l'archive est déroulée dans un répertoire temporaire voisin, qui n'est
// renommé sur la destination qu'une fois l'extraction complète et
// authentifiée. Un fichier falsifié en fin d'archive ne laisse donc pas un
// dossier à moitié extrait sous le nom attendu.
type atomicDir struct {
	path      string
	dest      string
	committed bool
}

func newAtomicDir(dest string) (*atomicDir, error) {
	// Un rename de dossier échoue si la destination existe déjà (et n'est pas
	// un dossier vide) : autant le dire tout de suite, et clairement.
	//
	// Pas de ErrDestinationExistante ici : ce refus est définitif, et la
	// sentinelle ferait ajouter « relance avec -force » par le CLI à un
	// message où -force n'a justement aucun effet.
	if _, err := os.Lstat(dest); err == nil {
		return nil, fmt.Errorf("%s existe déjà : déplace-le ou renomme-le avant d'extraire", dest)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("vérification de %s: %w", dest, err)
	}
	p, err := os.MkdirTemp(filepath.Dir(dest), ".chto-tmp-*")
	if err != nil {
		return nil, fmt.Errorf("création du dossier temporaire: %w", err)
	}
	if err := os.Chmod(p, 0700); err != nil {
		os.RemoveAll(p)
		return nil, fmt.Errorf("permissions du dossier temporaire: %w", err)
	}
	if err := trackTemp(p); err != nil {
		return nil, err
	}
	return &atomicDir{path: p, dest: dest}, nil
}

// commit rend l'arborescence durable puis la renomme. Sans ça, une coupure
// après le ✓ pourrait laisser des fichiers vides ou introuvables — alors que
// l'interface propose ensuite de supprimer le .chto. rendreDurable prend la
// voie la plus légère du système (durabilite_*.go).
func (a *atomicDir) commit() error {
	if err := rendreDurable(a.path); err != nil {
		return err
	}
	// Même raison que pour un fichier : le drapeau « caché » du temporaire
	// survivrait au renommage. Seul le dossier racine porte un nom à point.
	if d, err := os.Open(a.path); err == nil {
		rendreVisible(d)
		d.Close()
	}
	if err := basculer(a.path, a.dest); err != nil {
		return err
	}
	a.committed = true
	syncDir(filepath.Dir(a.dest))
	return nil
}

func (a *atomicDir) cleanup() {
	if a.committed {
		return
	}
	os.RemoveAll(a.path)
	untrackTemp(a.path)
}

// writerOnly masque l'interface io.Closer du writer sous-jacent.
//
// sio.EncryptWriter.Close() ferme le writer qu'on lui a donné. Sans ce
// masquage, notre fichier temporaire serait fermé avant qu'on puisse le
// Sync() puis le renommer, et en mode cascade il serait même fermé deux fois.
type writerOnly struct{ io.Writer }

// progressReader compte les octets réellement lus. La progression affichée
// suit donc le travail effectif, jamais une estimation.
type progressReader struct {
	r     io.Reader
	done  int64
	total int64
	fn    func(done, total int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.done += int64(n)
		p.fn(p.done, p.total)
	}
	return n, err
}

// --- Flux de chiffrement -----------------------------------------------

// Note sur sio.AES_GCM : la constante s'appelait AES_256_GCM jusqu'à la
// v0.4.3, elle a été renommée en v0.5.0 parce que la suite accepte aussi des
// clés de 128 bits. Ici les clés font toujours 32 octets, c'est donc bien de
// l'AES-256-GCM. La valeur écrite dans le format n'a pas changé (0), les
// fichiers restent interchangeables entre les deux versions de la librairie.

// cascadeWriteCloser ferme les deux couches du mode cascade dans l'ordre et
// remonte la première erreur rencontrée. Les deux Close() sont toujours
// tentés, même si le premier échoue.
type cascadeWriteCloser struct {
	inner io.WriteCloser
	outer io.WriteCloser
}

func (c *cascadeWriteCloser) Write(p []byte) (int, error) { return c.inner.Write(p) }

func (c *cascadeWriteCloser) Close() error {
	errInner := c.inner.Close()
	errOuter := c.outer.Close()
	if errInner != nil {
		return errInner
	}
	return errOuter
}

func initCipherWriter(dst io.Writer, algo byte, keys *keySet) (io.WriteCloser, error) {
	switch algo {
	case AlgoCascade:
		outerWriter, err := sio.EncryptWriter(dst, sio.Config{
			Key:          keys.Outer,
			CipherSuites: []byte{sio.CHACHA20_POLY1305},
		})
		if err != nil {
			return nil, fmt.Errorf("création du flux externe: %w", err)
		}
		innerWriter, err := sio.EncryptWriter(writerOnly{outerWriter}, sio.Config{
			Key:          keys.Inner,
			CipherSuites: []byte{sio.AES_GCM},
		})
		if err != nil {
			outerWriter.Close()
			return nil, fmt.Errorf("création du flux interne: %w", err)
		}
		return &cascadeWriteCloser{inner: innerWriter, outer: outerWriter}, nil

	case AlgoChaCha:
		return sio.EncryptWriter(dst, sio.Config{
			Key:          keys.Key,
			CipherSuites: []byte{sio.CHACHA20_POLY1305},
		})

	case AlgoAES:
		return sio.EncryptWriter(dst, sio.Config{
			Key:          keys.Key,
			CipherSuites: []byte{sio.AES_GCM},
		})

	default:
		return nil, fmt.Errorf("algorithme inconnu : %d", algo)
	}
}

func initCipherReader(src io.Reader, algo byte, keys *keySet) (io.Reader, error) {
	switch algo {
	case AlgoCascade:
		outerReader, err := sio.DecryptReader(src, sio.Config{
			Key:          keys.Outer,
			CipherSuites: []byte{sio.CHACHA20_POLY1305},
		})
		if err != nil {
			return nil, fmt.Errorf("init du déchiffrement externe: %w", err)
		}
		return sio.DecryptReader(outerReader, sio.Config{
			Key:          keys.Inner,
			CipherSuites: []byte{sio.AES_GCM},
		})

	case AlgoChaCha:
		return sio.DecryptReader(src, sio.Config{
			Key:          keys.Key,
			CipherSuites: []byte{sio.CHACHA20_POLY1305},
		})

	case AlgoAES:
		return sio.DecryptReader(src, sio.Config{
			Key:          keys.Key,
			CipherSuites: []byte{sio.AES_GCM},
		})

	default:
		return nil, fmt.Errorf("algorithme inconnu : %d", algo)
	}
}

// --- Couche de compression ---------------------------------------------

// zstdLevel : le niveau 3 est le compromis retenu. Au-delà, zstd devient
// nettement plus lent pour quelques pour cent de taille, ce qui annulerait la
// raison même de le préférer à gzip.
const zstdLevel = zstd.SpeedDefault

// initCompressWriter monte la couche de compression au-dessus de dst. Le writer
// renvoyé est nil quand aucune compression n'est demandée, ce qui évite au
// reste du code de distinguer les deux cas.
func initCompressWriter(dst io.Writer, comp byte) (io.WriteCloser, error) {
	switch comp {
	case CompNone:
		return nil, nil
	case CompZstd:
		// writerOnly : l'encodeur zstd ne doit pas refermer la couche de
		// chiffrement sous lui, c'est nous qui ordonnons les Close().
		w, err := zstd.NewWriter(writerOnly{dst}, zstd.WithEncoderLevel(zstdLevel))
		if err != nil {
			return nil, fmt.Errorf("création du flux zstd: %w", err)
		}
		return w, nil
	default:
		// gzip tombe ici : il est lu mais plus jamais écrit.
		return nil, validateCompWrite(comp)
	}
}

// initCompressReader monte la couche de décompression au-dessus de src et
// renvoie de quoi la relâcher.
func initCompressReader(src io.Reader, comp byte) (io.Reader, func(), error) {
	switch comp {
	case CompNone:
		return src, func() {}, nil
	case CompGzip:
		r, err := gzip.NewReader(src)
		if err != nil {
			return nil, nil, fmt.Errorf("création du flux gzip: %w", err)
		}
		return r, func() { r.Close() }, nil
	case CompZstd:
		// Un seul goroutine de décodage : le flux est déjà séquentiel et la
		// concurrence par défaut de zstd ne ferait que consommer de la mémoire.
		d, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1))
		if err != nil {
			return nil, nil, fmt.Errorf("création du flux zstd: %w", err)
		}
		return d.IOReadCloser(), func() { d.Close() }, nil
	default:
		return nil, nil, validateComp(comp)
	}
}

// --- API publique ------------------------------------------------------

// source décrit ce qu'on chiffre : un dossier déjà parcouru, ou un flux
// d'octets dont la taille est connue (fichier) ou non (entrée standard).
type source struct {
	plan *archivePlan
	r    io.Reader
	// size est la taille du clair, ou -1 quand elle est inconnue.
	size int64
	// meta est non nil quand le nom d'origine et la date doivent être conservés.
	// Toujours nil pour un dossier : le tar les porte déjà.
	meta *FileMetadata
}

// payloadSize renvoie la taille exacte de la charge utile qui sera chiffrée, et
// si elle est connue. Pour un dossier, c'est la taille du tar, en-têtes compris.
func (s source) payloadSize() (int64, bool, error) {
	if s.plan != nil {
		n, err := tarSize(s.plan)
		if err != nil {
			return 0, false, err
		}
		return n, true, nil
	}
	if s.size < 0 {
		return 0, false, nil
	}
	return s.size, true, nil
}

// Encrypt chiffre inputPath vers outputPath. inputPath peut être un fichier ou
// un dossier : dans ce second cas, l'arborescence est empaquetée en tar au fil
// du chiffrement et le drapeau FlagArchive est posé dans l'en-tête. Le fichier
// produit est toujours au format v3.
func Encrypt(inputPath, outputPath string, password []byte, opts Options) error {
	info, err := os.Stat(inputPath)
	if err != nil {
		return fmt.Errorf("lecture: %w", err)
	}

	var src source
	// Le scan du dossier a lieu avant la création de la sortie : une
	// arborescence refusée n'y laisse donc aucun fichier partiel.
	if info.IsDir() {
		plan, err := scanDirectory(inputPath)
		if err != nil {
			return err
		}
		src = source{plan: plan, size: plan.total}
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%s n'est ni un fichier régulier ni un dossier", inputPath)
	} else {
		inFile, err := os.Open(inputPath)
		if err != nil {
			return fmt.Errorf("lecture: %w", err)
		}
		defer inFile.Close()
		src = source{r: inFile, size: info.Size()}
		if opts.Metadata == MetadataMinimal {
			src.meta = newFileMetadata(inputPath, info.ModTime())
		}
	}

	out, err := newAtomicFile(outputPath, opts.Force)
	if err != nil {
		return err
	}
	defer out.cleanup()

	if err := encrypt(out.f, src, password, opts); err != nil {
		return err
	}
	return out.commit()
}

// EncryptStream chiffre src vers dst sans passer par le disque. size est la
// taille du clair, ou -1 si elle est inconnue — auquel cas la progression n'a
// pas de total et le remplissage n'est pas possible.
//
// Aucune écriture atomique ici : sur un tube, il n'y a pas de retour en
// arrière. C'est à l'appelant de ne pas diriger un flux vers un fichier qu'il
// tient à conserver.
func EncryptStream(dst io.Writer, src io.Reader, size int64, password []byte, opts Options) error {
	return encrypt(dst, source{r: src, size: size}, password, opts)
}

// encrypt monte la chaîne d'écriture (remplissage → compression → chiffrement)
// et l'exécute. Tous les chemins de chiffrement passent par ici.
func encrypt(dst io.Writer, src source, password []byte, opts Options) error {
	h, metaBlock, padding, err := preparerChiffrement(src, opts)
	if err != nil {
		return err
	}
	m, err := deriveMasterV4(password, h)
	if err != nil {
		return err
	}
	defer m.wipe()
	return chiffrerAvecMaitre(dst, src, h, m, opts, metaBlock, padding)
}

// preparerChiffrement valide les options et décide de tout ce qui précède la
// dérivation de clé : le bloc de métadonnées, la longueur du remplissage, le sel
// et l'en-tête (encore sans engagement ni enveloppe, qui viennent de la clé).
func preparerChiffrement(src source, opts Options) (*header, []byte, int64, error) {
	if err := opts.validate(); err != nil {
		return nil, nil, 0, err
	}
	algo := opts.Algo
	if algo == 0 {
		algo = AlgoAES
	}
	if err := validateAlgo(algo); err != nil {
		return nil, nil, 0, err
	}

	// Le bloc de métadonnées est sérialisé avant tout le reste : sa taille entre
	// dans le calcul du remplissage, sinon la longueur du nom d'origine
	// décalerait la taille finale hors du palier et se lirait dessus.
	var metaBlock []byte
	if src.meta != nil {
		block, err := marshalMetadata(src.meta)
		if err != nil {
			return nil, nil, 0, err
		}
		metaBlock = block
	}

	// Le remplissage doit être décidé avant l'écriture de l'en-tête : sa
	// longueur est inscrite en tête de la charge utile, et on ne revient pas en
	// arrière dans un flux.
	var padding int64
	if opts.Pad {
		payload, known, err := src.payloadSize()
		if err != nil {
			return nil, nil, 0, err
		}
		if !known {
			return nil, nil, 0, errors.New("le remplissage exige une taille d'entrée connue : impossible sur un flux")
		}
		// Le profil est validé ici, comme celui du KDF : une valeur inconnue
		// doit arrêter le chiffrement, pas retomber en silence sur le défaut.
		padProfile, err := ParsePadProfile(string(opts.PadProfile))
		if err != nil {
			return nil, nil, 0, err
		}
		padding = paddingFor(payload+int64(len(metaBlock)), padProfile)
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, 0, fmt.Errorf("génération du sel: %w", err)
	}

	profile, err := ParseKDFProfile(string(opts.KDF))
	if err != nil {
		return nil, nil, 0, err
	}

	h := &header{
		Version: currentVersion,
		Algo:    algo,
		Argon:   profile.argonPourEcriture(),
		Comp:    opts.Comp,
		Salt:    salt,
	}
	if src.plan != nil {
		h.Flags |= FlagArchive
	}
	if opts.Pad {
		h.Flags |= FlagPadded
	}
	if metaBlock != nil {
		h.Flags |= FlagMetadata
	}

	return h, metaBlock, padding, nil
}

// chiffrerAvecMaitre scelle le fichier et écrit le flux chiffré, à partir d'une
// clé maîtresse déjà dérivée. Elle existe pour séparer la dérivation Argon2,
// coûteuse (~256 Mio et une centaine de ms), du travail sur le flux : le fuzzing
// peut ainsi dériver une fois puis chiffrer des milliers de contenus, et un
// futur format à plusieurs destinataires pourra sceller la même clé de fichier
// pour chacun. Le contrat est celui de encrypt : m est effacée par l'appelant.
func chiffrerAvecMaitre(dst io.Writer, src source, h *header, m *masterV4, opts Options, metaBlock []byte, padding int64) error {
	algo := h.Algo

	// Scellement de la clé de fichier. L'ordre est imposé par les données
	// authentifiées : l'engagement doit être posé dans l'en-tête *avant* de
	// sceller, puisqu'il en fait partie, et l'en-tête ne peut être écrit
	// qu'ensuite, une fois l'enveloppe connue.
	h.Commit = m.commit

	dek, err := newDEK()
	if err != nil {
		return err
	}
	defer wipe(dek)

	wrapped, err := wrapDEK(m, h, dek)
	if err != nil {
		return err
	}
	h.Wrapped = wrapped

	if _, err := dst.Write(h.marshal()); err != nil {
		return fmt.Errorf("écriture du header: %w", err)
	}

	keys, err := keysFromDEK(dek, algo)
	if err != nil {
		return err
	}
	defer keys.wipe()

	cipherWriter, err := initCipherWriter(writerOnly{dst}, algo, keys)
	if err != nil {
		return err
	}

	compWriter, err := initCompressWriter(cipherWriter, opts.Comp)
	if err != nil {
		cipherWriter.Close()
		return err
	}
	var payloadDst io.Writer = cipherWriter
	if compWriter != nil {
		payloadDst = compWriter
	}

	// abort relâche les deux couches sur un chemin d'échec. Le compresseur doit
	// être fermé lui aussi : l'encodeur zstd fait tourner des goroutines de
	// travail, et le laisser ouvert les abandonnait vivantes à chaque erreur —
	// invisible sur une opération unique, une fuite pour qui appelle le paquet
	// en boucle.
	abort := func() {
		if compWriter != nil {
			compWriter.Close()
		}
		cipherWriter.Close()
	}

	if opts.Pad {
		if err := writePadding(payloadDst, padding); err != nil {
			abort()
			return err
		}
	}

	// Après le remplissage, avant le contenu : la lecture suit le même ordre.
	if metaBlock != nil {
		if _, err := payloadDst.Write(metaBlock); err != nil {
			abort()
			return fmt.Errorf("écriture des métadonnées: %w", err)
		}
	}

	if src.plan != nil {
		if err := writeArchive(payloadDst, src.plan, opts.Progress); err != nil {
			abort()
			return err
		}
	} else {
		total := src.size
		if total < 0 {
			total = 0
		}
		if _, err := io.Copy(payloadDst, withProgress(src.r, total, opts.Progress)); err != nil {
			abort()
			return fmt.Errorf("chiffrement: %w", err)
		}
	}

	// Les Close() ne sont pas différés : c'est le Close() de sio qui scelle et
	// écrit le dernier bloc. Ignorer son erreur — ce que faisait la v1 —
	// revient à annoncer « Opération réussie » sur un fichier tronqué dès que
	// le disque est plein.
	if compWriter != nil {
		if err := compWriter.Close(); err != nil {
			cipherWriter.Close()
			return fmt.Errorf("finalisation de la compression: %w", err)
		}
	}
	if err := cipherWriter.Close(); err != nil {
		return fmt.Errorf("finalisation du chiffrement: %w", err)
	}
	return nil
}

// Decrypt déchiffre inputPath vers outputPath. L'algorithme, la compression, le
// remplissage, la nature du contenu (fichier ou dossier) et les paramètres
// Argon2 sont lus dans l'en-tête ; seul opts.Progress est pris en compte ici.
//
// Si le fichier contient un dossier, outputPath est créé comme dossier et
// l'arborescence y est extraite. outputPath ne doit alors pas déjà exister.
func Decrypt(inputPath, outputPath string, password []byte, opts Options) error {
	_, err := DecryptTo(inputPath, outputPath, password, opts)
	return err
}

// DecryptResult décrit ce qu'a produit un déchiffrement.
type DecryptResult struct {
	// Metadata est non nil quand le fichier portait un nom d'origine et une
	// date. Ces valeurs viennent de l'intérieur du chiffrement, donc après
	// authentification, et le nom a été assaini.
	Metadata *FileMetadata
	// Archive vaut true quand la sortie est une arborescence, pas un fichier.
	Archive bool
}

// DecryptTo est Decrypt, en rendant compte de ce qui a été trouvé dans le
// fichier. Les appelants qui veulent signaler le nom d'origine passent par là.
func DecryptTo(inputPath, outputPath string, password []byte, opts Options) (DecryptResult, error) {
	var res DecryptResult

	inFile, size, err := openInput(inputPath)
	if err != nil {
		return res, err
	}
	defer inFile.Close()

	// Le flux est monté avant que la sortie n'existe : un en-tête invalide ou
	// un mauvais mot de passe échoue donc sans rien créer.
	src, h, closeSrc, err := openDecrypted(inFile, size, password, opts)
	if err != nil {
		return res, err
	}
	defer closeSrc()

	res.Metadata = h.Meta
	res.Archive = h.archive()

	if h.archive() {
		out, err := newAtomicDir(outputPath)
		if err != nil {
			return res, err
		}
		defer out.cleanup()

		if err := extractArchive(src, out.path); err != nil {
			return res, err
		}
		return res, out.commit()
	}

	out, err := newAtomicFile(outputPath, opts.Force)
	if err != nil {
		return res, err
	}
	defer out.cleanup()

	if _, err := io.Copy(out.f, src); err != nil {
		return res, fmt.Errorf("déchiffrement: %w", err)
	}

	if err := out.commit(); err != nil {
		return res, err
	}

	// La date est restituée après le rename : la poser sur le temporaire
	// n'aurait servi à rien. L'échec n'est pas fatal — le contenu, lui, est
	// écrit et authentifié.
	if h.Meta != nil && !h.Meta.ModTime.IsZero() {
		_ = os.Chtimes(outputPath, h.Meta.ModTime, h.Meta.ModTime)
	}
	return res, nil
}

// DecryptStream déchiffre src vers dst. Quand le fichier contient un dossier,
// c'est le flux tar lui-même qui est écrit : il n'y a rien à extraire sur un
// tube, et `| tar xf -` fait le reste.
//
// Comme EncryptStream, sans écriture atomique — et le clair sort au fil de
// l'eau, donc avant que l'authentification de la fin du fichier soit connue.
// Acceptable vers un tube, jamais vers un fichier qu'on tient à conserver.
func DecryptStream(dst io.Writer, src io.Reader, password []byte, opts Options) error {
	r, _, closeSrc, err := openDecrypted(src, 0, password, opts)
	if err != nil {
		return err
	}
	defer closeSrc()

	if _, err := io.Copy(dst, r); err != nil {
		return fmt.Errorf("déchiffrement: %w", err)
	}
	return nil
}

// Verify contrôle qu'un fichier est intact et déchiffrable, sans rien écrire
// sur le disque : tout part vers io.Discard. Utile pour vérifier une
// sauvegarde sans avoir la place — ou l'envie — de l'extraire.
func Verify(inputPath string, password []byte, opts Options) error {
	inFile, size, err := openInput(inputPath)
	if err != nil {
		return err
	}
	defer inFile.Close()
	return verify(inFile, size, password, opts)
}

// VerifyStream est Verify sur un flux, pour contrôler une sauvegarde qui arrive
// par un tube sans jamais la poser sur le disque.
func VerifyStream(src io.Reader, password []byte, opts Options) error {
	return verify(src, 0, password, opts)
}

func verify(in io.Reader, size int64, password []byte, opts Options) error {
	src, h, closeSrc, err := openDecrypted(in, size, password, opts)
	if err != nil {
		return err
	}
	defer closeSrc()

	// Pour une archive, on déroule le tar plutôt que de jeter les octets en
	// vrac : ça contrôle aussi que l'extraction serait acceptée, donc qu'une
	// sauvegarde de dossier est réellement restaurable.
	if h.archive() {
		if err := checkArchive(src); err != nil {
			return fmt.Errorf("vérification: %w", err)
		}
		return nil
	}

	if _, err := io.Copy(io.Discard, src); err != nil {
		return fmt.Errorf("vérification: %w", err)
	}
	return nil
}

// openInput ouvre un .chto et renvoie sa taille, pour que la progression ait un
// total.
func openInput(path string) (*os.File, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("lecture: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, fmt.Errorf("taille du fichier d'entrée: %w", err)
	}
	return f, info.Size(), nil
}

// openDecrypted monte la chaîne de lecture (déchiffrement → décompression →
// saut du remplissage) et renvoie de quoi la refermer. Partagé par tous les
// chemins de lecture pour qu'ils ne puissent pas diverger. Un total nul
// signifie que la taille d'entrée est inconnue.
func openDecrypted(in io.Reader, total int64, password []byte, opts Options) (io.Reader, *header, func(), error) {
	h, err := readHeader(in)
	if err != nil {
		return nil, nil, nil, err
	}

	// Une archive réduite à son en-tête doit être signalée comme tronquée.
	//
	// sio accepte un flux sans aucun paquet et renvoie EOF tout de suite ; un tar
	// vide, lui, renvoie EOF dès la première entrée. Sans ce contrôle, un .chto
	// de dossier coupé juste après l'en-tête produisait donc un dossier *vide*
	// sans la moindre erreur — le pire des cas pour une sauvegarde, où l'on
	// croirait avoir restauré un dossier vide au lieu d'être averti. Or une
	// archive a toujours une charge utile : même un dossier vide donne les deux
	// blocs de fin du tar.
	//
	// Le contrôle ne peut pas être généralisé : pour un fichier ordinaire, sio
	// ne produit rien à partir d'un clair vide, donc « charge utile absente » et
	// « fichier vide » sont indistinguables. Un fichier coupé n'importe où
	// ailleurs qu'exactement sur la frontière de l'en-tête échoue de toute façon
	// sur l'authentification.
	if h.archive() {
		var premier [1]byte
		if _, err := io.ReadFull(in, premier[:]); err != nil {
			return nil, nil, nil, fmt.Errorf("%w : la charge utile est absente", errTruncated)
		}
		in = io.MultiReader(bytes.NewReader(premier[:]), in)
	}

	keys, err := deriveKeys(password, h)
	if err != nil {
		return nil, nil, nil, err
	}
	src, closeAll, err := monterLecture(in, total, h, keys, opts)
	if err != nil {
		return nil, nil, nil, err
	}
	return src, h, closeAll, nil
}

// monterLecture monte la chaîne de lecture à partir de clés déjà dérivées.
// Elle existe pour séparer la dérivation Argon2, coûteuse, du travail sur le
// flux : le fuzzing dérive une fois puis relit des milliers de contenus, et un
// futur format à plusieurs destinataires ouvrira le même flux avec la clé de
// chacun. Elle prend possession de keys : les clés sont effacées par le
// closer renvoyé, ou tout de suite si le montage échoue. h.Meta est renseigné
// quand le fichier porte des métadonnées.
func monterLecture(in io.Reader, total int64, h *header, keys *keySet, opts Options) (io.Reader, func(), error) {
	closers := []func(){keys.wipe}
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	fail := func(err error) (io.Reader, func(), error) {
		closeAll()
		return nil, nil, err
	}

	// L'en-tête a déjà été consommé : le compteur ne verra que ce qui reste,
	// il faut donc l'ôter du total pour que la progression atteigne 100 %.
	restant := total - int64(len(h.Raw))
	if total <= 0 {
		restant = 0
	}
	src, err := initCipherReader(withProgress(in, restant, opts.Progress), h.Algo, keys)
	if err != nil {
		return fail(err)
	}

	src, releaseComp, err := initCompressReader(src, h.Comp)
	if err != nil {
		return fail(err)
	}
	closers = append(closers, releaseComp)

	// Le remplissage est en tête de la charge utile : le sauter ici, une fois
	// pour toutes, évite que chaque appelant ait à y penser.
	if h.padded() {
		if err := skipPadding(src); err != nil {
			return fail(err)
		}
	}

	// Les métadonnées suivent immédiatement le remplissage, dans le même ordre
	// qu'à l'écriture. Les lire ici est obligatoire, pas optionnel : laissées
	// dans le flux, elles seraient recopiées en tête du clair.
	if h.hasMetadata() {
		meta, err := readMetadata(src)
		if err != nil {
			return fail(err)
		}
		h.Meta = meta
	}

	return src, closeAll, nil
}

// Details décrit un .chto tel que son en-tête l'annonce.
type Details struct {
	Version    byte
	Algo       string
	KDF        string
	Compressed bool
	// Comp nomme l'algorithme de compression ("aucune", "gzip", "zstd").
	Comp string
	// Archive vaut true quand le fichier contient un dossier : le
	// déchiffrement produira une arborescence, pas un fichier.
	Archive bool
	// Padded vaut true quand la taille réelle du clair est masquée par du
	// remplissage.
	Padded bool
	// Metadata vaut true quand le fichier porte le nom d'origine et la date.
	// Le drapeau est dans l'en-tête, donc lisible sans mot de passe ; leur
	// contenu, lui, est à l'intérieur du chiffrement.
	Metadata bool
}

// Inspect lit l'en-tête d'un .chto sans le déchiffrer, pour que l'interface
// puisse annoncer les paramètres réels du fichier avant de demander le mot de
// passe.
func Inspect(path string) (Details, error) {
	f, err := os.Open(path)
	if err != nil {
		return Details{}, fmt.Errorf("lecture: %w", err)
	}
	defer f.Close()

	h, err := readHeader(f)
	if err != nil {
		return Details{}, err
	}
	return Details{
		Version:    h.Version,
		Algo:       AlgoName(h.Algo),
		KDF:        "argon2id  " + h.Argon.String(),
		Compressed: h.compressed(),
		Comp:       CompName(h.Comp),
		Archive:    h.archive(),
		Padded:     h.padded(),
		Metadata:   h.hasMetadata(),
	}, nil
}

func withProgress(r io.Reader, total int64, fn func(done, total int64)) io.Reader {
	if fn == nil {
		return r
	}
	return &progressReader{r: r, total: total, fn: fn}
}
