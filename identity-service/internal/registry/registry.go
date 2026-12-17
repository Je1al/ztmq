// Package registry ведёт реестр действующих сертификатов.
//
// Подписи CA недостаточно: брокер пускает только сертификаты из реестра. Поэтому отозвать
// клиента можно сразу, не дожидаясь конца срока, а сертификат, выпущенный в обход реестра,
// не действует совсем.
package registry

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

const stateVersion = 1

// maxAccepted - сколько сертификатов одного клиента могут действовать одновременно при
// обновлении. Не даёт запрашивать новые сертификаты без конца.
const maxAccepted = 5

// History - сколько после окончания срока помним, на что заменили сертификат. Если хозяина
// обокрали, пока он был выключен, кража обнаружится, когда он вернётся в этот срок.
const History = 7 * 24 * time.Hour

// Ошибки, которые различает вызывающий.
var (
	ErrUnknown  = errors.New("такого клиента нет в реестре")
	ErrRevoked  = errors.New("клиент отозван")
	ErrExpired  = errors.New("срок сертификата уже истёк")
	ErrStale    = errors.New("сертификат, который обновляют, больше не действует")
	ErrTooMany  = errors.New("слишком частые обновления")
	ErrReplaced = errors.New("этот сертификат уже заменён новым")
	ErrNotInTPM = errors.New("ключ сертификата не тот, что заверил TPM клиента")
	ErrOtherTPM = errors.New("клиент уже привязан к другому TPM")
)

// Registry - реестр. Одновременно им может пользоваться только одна горутина.
type Registry struct {
	// overlap - сколько после замены ещё принимается прежний сертификат. За это время
	// клиент успевает переключиться на новый.
	overlap time.Duration
	clients map[string]*record
}

type record struct {
	// Certificates: номер сертификата и до какого времени он принимается, Unix-время.
	Certificates map[string]int64 `json:"certificates"`
	// Current - номер последнего выпущенного сертификата.
	Current    string      `json:"current"`
	Revocation *Revocation `json:"revocation,omitempty"`
	// Renewals: номер прежнего сертификата и на что его заменили.
	Renewals map[string]Renewal `json:"renewals,omitempty"`
	// TPM - если ключ клиента живёт в TPM и это доказано аттестацией (решение 090).
	TPM *TPM `json:"tpm,omitempty"`
}

// TPM - к какому TPM привязан клиент. Сертификат такому клиенту выдаётся только на ключ,
// который заверил этот TPM.
type TPM struct {
	EK  string `json:"ek"`  // SHA-256 сертификата EK: какой это TPM
	AK  []byte `json:"ak"`  // открытая часть ключа аттестации AK (TPM2B_PUBLIC)
	Key string `json:"key"` // SHA-256 ключа, который TPM заверил последним
}

// Revocation - отзыв клиента.
type Revocation struct {
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// New создаёт пустой реестр.
func New(overlap time.Duration) *Registry {
	return &Registry{overlap: overlap, clients: map[string]*record{}}
}

// Enroll добавляет новый сертификат. Прежние сертификаты клиента действуют ещё overlap.
// Известный сертификат ничего не меняет: команды выпуска регистрируют всё, что лежит на диске.
// Отозванного клиента не возвращает: для этого нужен Restore. Клиенту, привязанному к TPM,
// принимает только сертификат на ключ, который этот TPM заверил.
func (r *Registry) Enroll(certificate Certificate, now time.Time) error {
	return r.enroll(certificate, now, true)
}

// enroll - Enroll; checkTPM false только при обновлении: там новый ключ сверяет со справкой
// TPM вызывающий.
func (r *Registry) enroll(certificate Certificate, now time.Time, checkTPM bool) error {
	if !now.Before(certificate.NotAfter) {
		return ErrExpired
	}
	c, ok := r.clients[certificate.Client]
	if !ok {
		c = &record{Certificates: map[string]int64{}}
		r.clients[certificate.Client] = c
	}
	if c.Revocation != nil {
		return ErrRevoked
	}
	if checkTPM && c.TPM != nil && certificate.Key != c.TPM.Key {
		return ErrNotInTPM
	}
	if _, known := c.Certificates[certificate.Serial]; known {
		return nil
	}
	if _, replaced := c.Renewals[certificate.Serial]; replaced {
		return ErrReplaced // старая копия не должна вытеснить то, на что её заменили
	}
	deadline := now.Add(r.overlap).Unix()
	for serial, until := range c.Certificates {
		if c.Certificates[serial] = min(until, deadline); c.Certificates[serial] <= now.Unix() {
			delete(c.Certificates, serial)
		}
	}
	c.Certificates[certificate.Serial] = certificate.NotAfter.Unix()
	c.Current = certificate.Serial
	return nil
}

// CheckRenewal проверяет, можно ли обновить сертификат parent клиента client.
func (r *Registry) CheckRenewal(client, parent string, now time.Time) error {
	c, ok := r.clients[client]
	if !ok {
		return ErrUnknown
	}
	if c.Revocation != nil {
		return ErrRevoked
	}
	accepted := 0
	for _, until := range c.Certificates {
		if now.Unix() < until {
			accepted++
		}
	}
	if now.Unix() >= c.Certificates[parent] {
		return ErrStale
	}
	if accepted >= maxAccepted {
		return ErrTooMany
	}
	return nil
}

// Renewal - состоявшееся обновление: кто и на что заменил сертификат.
type Renewal struct {
	Key    string    `json:"key"`    // отпечаток нового открытого ключа
	Serial string    `json:"serial"` // номер нового сертификата
	At     time.Time `json:"at"`
	From   string    `json:"from"` // адрес, с которого пришёл запрос
	// Chain - выданная цепочка, на случай если ответ не дошёл до устройства. Хранится,
	// пока новый сертификат действует.
	Chain string `json:"chain,omitempty"`
	// ExpiresAt - конец срока нового сертификата, Unix-время.
	ExpiresAt int64 `json:"expires_at"`
}

// Reuse - доказательство кражи: один сертификат пытались обновить с двумя разными ключами.
type Reuse struct {
	Parent string
	First  Renewal
}

func (r Reuse) Error() string {
	return fmt.Sprintf("сертификат %.12s уже обновили с другим ключом %s с адреса %s",
		r.Parent, r.First.At.UTC().Format(time.DateTime), r.First.From)
}

// Renewed ищет прошлое обновление сертификата parent.
//
// Каждый сертификат обновляют один раз. Если приходит второй запрос с тем же новым ключом,
// это то же устройство, до которого не дошёл ответ: возвращаем выданную тогда цепочку.
// Если ключ другой, значит, прежний ключ есть у двоих, и возвращаем Reuse. Кто из них вор,
// узнать нельзя.
//
// Пустая цепочка без ошибки значит, что этот сертификат ещё не обновляли.
func (r *Registry) Renewed(client, parent, key string) (string, error) {
	c, ok := r.clients[client]
	if !ok {
		return "", nil
	}
	if c.Revocation != nil {
		return "", ErrRevoked
	}
	previous, ok := c.Renewals[parent]
	if !ok {
		return "", nil
	}
	if previous.Key != key {
		return "", Reuse{Parent: parent, First: previous}
	}
	return previous.Chain, nil
}

// Renew заменяет сертификат parent новым и запоминает это. Все условия проверяет заново: пока
// новый сертификат выпускали, клиента могли отозвать или обновить с другим ключом.
// Возвращает цепочку, которую нужно отдать устройству.
func (r *Registry) Renew(parent string, next Certificate, renewal Renewal, now time.Time) (string, error) {
	if chain, err := r.Renewed(next.Client, parent, renewal.Key); chain != "" || err != nil {
		return chain, err
	}
	if err := r.CheckRenewal(next.Client, parent, now); err != nil {
		return "", err
	}
	if err := r.enroll(next, now, false); err != nil {
		return "", err
	}
	renewal.Serial, renewal.At, renewal.ExpiresAt = next.Serial, now, next.NotAfter.Unix()
	c := r.clients[next.Client]
	if c.TPM != nil {
		c.TPM.Key = next.Key // новый ключ заверен тем же TPM, это проверил вызывающий
	}
	if c.Renewals == nil {
		c.Renewals = map[string]Renewal{}
	}
	c.Renewals[parent] = renewal
	return renewal.Chain, nil
}

// Restore возвращает клиента после отзыва. Действует только новый сертификат: прежние могли
// быть украдены. История обновлений тоже начинается заново, иначе вор со старым ключом мог бы
// вызвать новый отзыв.
func (r *Registry) Restore(certificate Certificate, now time.Time) error {
	if !now.Before(certificate.NotAfter) {
		return ErrExpired
	}
	var tpm *TPM
	if c, ok := r.clients[certificate.Client]; ok {
		if _, old := c.Certificates[certificate.Serial]; old && c.Revocation != nil {
			return fmt.Errorf("%w: этот сертификат выпущен до отзыва, нужен новый", ErrRevoked)
		}
		// TPM у устройства тот же: вор не мог унести из него ключ, поэтому привязка остаётся.
		if tpm = c.TPM; tpm != nil && certificate.Key != tpm.Key {
			return ErrNotInTPM
		}
	}
	r.clients[certificate.Client] = &record{
		Certificates: map[string]int64{certificate.Serial: certificate.NotAfter.Unix()},
		Current:      certificate.Serial,
		TPM:          tpm,
	}
	return nil
}

// Bind привязывает клиента к TPM: его ключ заверен аттестацией. Клиент уже должен быть в
// реестре. Привязку к другому TPM не меняет: это сделал бы только тот, кто подменил устройство.
// Отзыв не снимает: отозванному клиенту Bind только запоминает новый заверенный ключ, а
// вернуть его может лишь Restore.
func (r *Registry) Bind(client string, tpm TPM) error {
	c, ok := r.clients[client]
	if !ok {
		return ErrUnknown
	}
	if c.TPM != nil && c.TPM.EK != tpm.EK {
		return ErrOtherTPM
	}
	if c.Certificates[c.Current] == 0 {
		return ErrUnknown
	}
	c.TPM = &tpm
	return nil
}

// Bound возвращает привязку клиента к TPM, если она есть.
func (r *Registry) Bound(client string) (TPM, bool) {
	if c, ok := r.clients[client]; ok && c.TPM != nil {
		return *c.TPM, true
	}
	return TPM{}, false
}

// Revoke отзывает клиента вместе со всеми его сертификатами. Неизвестное имя - ошибка:
// при опечатке оператор должен узнать, что никого не отозвал.
func (r *Registry) Revoke(client, reason string, now time.Time) error {
	c, ok := r.clients[client]
	if !ok {
		return ErrUnknown
	}
	if c.Revocation == nil { // важны время и причина первого отзыва
		c.Revocation = &Revocation{At: now, Reason: reason}
	}
	return nil
}

// Prune забывает то, что больше не понадобится: выданные цепочки с истёкшим сроком, старую
// историю и клиентов, у которых не осталось ни сертификатов, ни истории. Отозванных помнит
// всегда.
func (r *Registry) Prune(now time.Time) {
	maps.DeleteFunc(r.clients, func(_ string, c *record) bool {
		for parent, renewal := range c.Renewals {
			switch expires := time.Unix(renewal.ExpiresAt, 0); {
			case !now.Before(expires.Add(History)):
				delete(c.Renewals, parent)
			case !now.Before(expires):
				renewal.Chain = ""
				c.Renewals[parent] = renewal
			}
		}
		for _, until := range c.Certificates {
			if now.Unix() < until {
				return false
			}
		}
		return c.Revocation == nil && len(c.Renewals) == 0
	})
}

// Access - то, что видит политика: data.identity.clients.
type Access struct {
	Revoked      bool             `json:"revoked"`
	Certificates map[string]int64 `json:"certificates"`
	TPM          bool             `json:"tpm"` // ключ клиента в TPM, это доказано аттестацией
}

// Access возвращает данные для политики.
func (r *Registry) Access() map[string]Access {
	access := make(map[string]Access, len(r.clients))
	for id, c := range r.clients {
		access[id] = Access{Revoked: c.Revocation != nil, Certificates: maps.Clone(c.Certificates), TPM: c.TPM != nil}
	}
	return access
}

// State - состояние клиента для оператора.
type State struct {
	Client     string      `json:"client"`
	Serial     string      `json:"serial"`
	ExpiresAt  time.Time   `json:"expires_at"`
	Replaced   int         `json:"replaced"` // сколько прежних сертификатов ещё принимается
	Revocation *Revocation `json:"revocation,omitempty"`
	TPM        bool        `json:"tpm"`
}

// Snapshot возвращает состояние всех клиентов по алфавиту.
func (r *Registry) Snapshot(now time.Time) []State {
	states := make([]State, 0, len(r.clients))
	for id, c := range r.clients {
		state := State{Client: id, Serial: c.Current, ExpiresAt: time.Unix(c.Certificates[c.Current], 0).UTC(), TPM: c.TPM != nil}
		if c.Revocation != nil {
			revocation := *c.Revocation
			state.Revocation = &revocation
		}
		for serial, until := range c.Certificates {
			if serial != c.Current && now.Unix() < until {
				state.Replaced++
			}
		}
		states = append(states, state)
	}
	slices.SortFunc(states, func(a, b State) int { return cmp.Compare(a.Client, b.Client) })
	return states
}

// Saved - реестр для хранения между запусками.
type Saved struct {
	Version int               `json:"version"`
	Clients map[string]record `json:"clients"`
}

// Save возвращает копию реестра.
func (r *Registry) Save() Saved {
	saved := Saved{Version: stateVersion, Clients: make(map[string]record, len(r.clients))}
	for id, c := range r.clients {
		saved.Clients[id] = record{
			Certificates: maps.Clone(c.Certificates), Current: c.Current,
			Revocation: c.Revocation, Renewals: maps.Clone(c.Renewals), TPM: c.TPM,
		}
	}
	return saved
}

// Load восстанавливает реестр. Испорченный не принимает: в нём могли пропасть отзывы.
func Load(saved Saved, overlap time.Duration) (*Registry, error) {
	if saved.Version != stateVersion {
		return nil, fmt.Errorf("неизвестная версия реестра %d", saved.Version)
	}
	r := New(overlap)
	for id, c := range saved.Clients {
		if _, ok := c.Certificates[c.Current]; id == "" || !ok {
			return nil, fmt.Errorf("клиент %q: нет действующего сертификата", id)
		}
		r.clients[id] = &record{Certificates: c.Certificates, Current: c.Current, Revocation: c.Revocation, Renewals: c.Renewals, TPM: c.TPM}
	}
	return r, nil
}
