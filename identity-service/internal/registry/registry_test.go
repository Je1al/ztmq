package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

const overlap = 10 * time.Minute

var start = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

// cert - сертификат на сутки, выпущенный в момент at.
func cert(client, serial string, at time.Time) Certificate {
	return Certificate{Client: client, Serial: serial, NotAfter: at.Add(24 * time.Hour)}
}

func enrolled(t *testing.T, certificates ...Certificate) *Registry {
	t.Helper()
	r := New(overlap)
	for _, c := range certificates {
		if err := r.Enroll(c, start); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// accepted повторяет правило политики: не отозван, номер есть, время не вышло.
func accepted(r *Registry, client, serial string, now time.Time) bool {
	access, ok := r.Access()[client]
	return ok && !access.Revoked && now.Unix() < access.Certificates[serial]
}

func TestOnlyEnrolledCertificatesAreAccepted(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	if !accepted(r, "device-001", "a1", start) {
		t.Error("сертификат из реестра не принят")
	}
	if accepted(r, "device-001", "b2", start) || accepted(r, "device-002", "a1", start) {
		t.Error("принят сертификат не из реестра")
	}
}

func TestRevokeStopsAllCertificates(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start), cert("device-001", "b2", start), cert("device-002", "c3", start))
	if err := r.Revoke("device-001", "украден", start); err != nil {
		t.Fatal(err)
	}
	if accepted(r, "device-001", "a1", start) || accepted(r, "device-001", "b2", start) {
		t.Error("сертификат отозванного клиента принят")
	}
	if !accepted(r, "device-002", "c3", start) {
		t.Error("отзыв задел другого клиента")
	}
}

func TestRevokeUnknownClientIsAnError(t *testing.T) {
	if err := enrolled(t, cert("device-001", "a1", start)).Revoke("devcie-001", "", start); !errors.Is(err, ErrUnknown) {
		t.Errorf("опечатка в имени не замечена: %v", err)
	}
}

func TestSecondRevocationKeepsFirstReason(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	for n, reason := range []string{"первая", "вторая"} {
		if err := r.Revoke("device-001", reason, start.Add(time.Duration(n)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if got := r.Snapshot(start)[0].Revocation; got.Reason != "первая" || !got.At.Equal(start) {
		t.Errorf("первый отзыв потерян: %+v", got)
	}
}

// make up выпускает сертификаты всем. Отозванный клиент от этого ожить не должен.
func TestOrdinaryEnrollDoesNotReviveRevoked(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	r.Revoke("device-001", "", start)
	if err := r.Enroll(cert("device-001", "b2", start), start); !errors.Is(err, ErrRevoked) {
		t.Errorf("ожидался отказ, получено %v", err)
	}
	if accepted(r, "device-001", "b2", start) {
		t.Error("отозванный клиент вернулся с новым сертификатом")
	}
}

func TestRestoreAcceptsOnlyNewCertificate(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start), cert("device-001", "b2", start))
	r.Revoke("device-001", "", start)
	for _, old := range []string{"a1", "b2"} {
		if err := r.Restore(cert("device-001", old, start), start); !errors.Is(err, ErrRevoked) {
			t.Errorf("сертификат %s, выпущенный до отзыва, принят: %v", old, err)
		}
	}
	if err := r.Restore(cert("device-001", "c3", start), start); err != nil {
		t.Fatal(err)
	}
	if !accepted(r, "device-001", "c3", start) {
		t.Error("новый сертификат не принят")
	}
	if accepted(r, "device-001", "a1", start) || accepted(r, "device-001", "b2", start) {
		t.Error("после возвращения принят старый сертификат")
	}
}

func TestReplacedCertificateExpiresAfterOverlap(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	later := start.Add(16 * time.Hour)
	if err := r.Enroll(cert("device-001", "b2", later), later); err != nil {
		t.Fatal(err)
	}
	if !accepted(r, "device-001", "a1", later.Add(overlap-time.Second)) {
		t.Error("старый сертификат погас раньше, чем клиент успел переключиться")
	}
	if accepted(r, "device-001", "a1", later.Add(overlap)) {
		t.Error("старый сертификат действует дольше положенного")
	}
	if !accepted(r, "device-001", "b2", later.Add(23*time.Hour)) {
		t.Error("новый сертификат не действует")
	}
}

// Частые замены не должны продлевать жизнь старым сертификатам и копить их в реестре.
func TestRepeatedEnrollDoesNotExtendOldCertificates(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	now := start
	for _, serial := range []string{"b2", "c3", "d4", "e5"} {
		now = now.Add(overlap / 2)
		if err := r.Enroll(cert("device-001", serial, now), now); err != nil {
			t.Fatal(err)
		}
	}
	if accepted(r, "device-001", "a1", start.Add(overlap*2)) {
		t.Error("новые замены продлили первый сертификат")
	}
	if kept := len(r.Access()["device-001"].Certificates); kept > 3 {
		t.Errorf("в реестре накопилось %d сертификатов", kept)
	}
}

func TestSameCertificateTwiceChangesNothing(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start), cert("device-001", "b2", start))
	before := r.Access()["device-001"].Certificates
	if err := r.Enroll(cert("device-001", "b2", start), start.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if after := r.Access()["device-001"].Certificates; !maps.Equal(before, after) {
		t.Errorf("было %v, стало %v", before, after)
	}
}

// renew обновляет сертификат parent. key - отпечаток нового ключа.
func renew(r *Registry, parent, key string, next Certificate, now time.Time) error {
	_, err := r.Renew(parent, next, Renewal{Key: key, From: "10.0.0.1", Chain: "цепочка " + next.Serial}, now)
	return err
}

// --- Кража ключа ---

// Ключ от сертификата a1 есть и у хозяина, и у вора. Кто бы ни обновился первым, второй
// выдаст кражу.
func TestSecondRenewalWithOtherKeyIsTheft(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	if err := renew(r, "a1", "вор", cert("device-001", "b2", start), start); err != nil {
		t.Fatal(err)
	}
	// Неважно, действует ли ещё a1 и сколько прошло времени.
	for _, wait := range []time.Duration{time.Second, time.Hour, 3 * 24 * time.Hour} {
		now := start.Add(wait)
		r.Prune(now)
		err := renew(r, "a1", "хозяин", cert("device-001", "c3", now), now)
		var reuse Reuse
		if !errors.As(err, &reuse) || reuse.First.Key != "вор" || reuse.First.From != "10.0.0.1" || !reuse.First.At.Equal(start) {
			t.Errorf("через %v: %v", wait, err)
		}
		if accepted(r, "device-001", "c3", now) {
			t.Errorf("через %v второй запрос получил сертификат", wait)
		}
	}
}

// Ответ не дошёл, и устройство повторило запрос с тем же ключом. Это не кража.
func TestRepeatWithSameKeyReturnsSameCertificate(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	if err := renew(r, "a1", "ключ", cert("device-001", "b2", start), start); err != nil {
		t.Fatal(err)
	}
	// a1 погас через 10 минут, но получить выданный взамен сертификат ещё можно.
	for _, wait := range []time.Duration{time.Second, time.Hour, 23 * time.Hour} {
		now := start.Add(wait)
		r.Prune(now)
		if chain, err := r.Renewed("device-001", "a1", "ключ"); chain != "цепочка b2" || err != nil {
			t.Errorf("через %v: %q, %v", wait, chain, err)
		}
		// То же, если повтор дошёл до самой записи: новый сертификат c3 не нужен.
		chain, err := r.Renew("a1", cert("device-001", "c3", now), Renewal{Key: "ключ", Chain: "цепочка c3"}, now)
		if chain != "цепочка b2" || err != nil || accepted(r, "device-001", "c3", now) {
			t.Errorf("через %v: %q, %v", wait, chain, err)
		}
	}
	// Когда истёк и новый сертификат, отдавать его незачем.
	r.Prune(start.Add(24 * time.Hour))
	if chain, err := r.Renewed("device-001", "a1", "ключ"); chain != "" || err != nil {
		t.Errorf("после окончания срока: %q, %v", chain, err)
	}
}

func TestNotRenewedYet(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	for _, client := range []string{"device-001", "device-009"} {
		if chain, err := r.Renewed(client, "a1", "ключ"); chain != "" || err != nil {
			t.Errorf("%s: %q, %v", client, chain, err)
		}
	}
	r.Revoke("device-001", "", start)
	if _, err := r.Renewed("device-001", "a1", "ключ"); !errors.Is(err, ErrRevoked) {
		t.Errorf("отозванный клиент: %v", err)
	}
}

// После кражи клиента вернули с новым сертификатом. Вор со старым ключом не должен суметь
// отозвать его снова.
func TestRestoreForgetsHistory(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	renew(r, "a1", "вор", cert("device-001", "b2", start), start)
	r.Revoke("device-001", "кража", start)
	if err := r.Restore(cert("device-001", "c3", start), start); err != nil {
		t.Fatal(err)
	}
	for _, parent := range []string{"a1", "b2"} {
		if err := renew(r, parent, "ещё один ключ", cert("device-001", "d4", start), start); !errors.Is(err, ErrStale) {
			t.Errorf("старый сертификат %s: %v", parent, err)
		}
	}
	if !accepted(r, "device-001", "c3", start) {
		t.Error("возвращённый клиент потерял доступ")
	}
}

func TestHistorySurvivesRestartAndIsForgottenLater(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	renew(r, "a1", "вор", cert("device-001", "b2", start), start)
	data, _ := json.Marshal(r.Save())
	var saved Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	r, err := Load(saved, overlap)
	if err != nil {
		t.Fatal(err)
	}
	var reuse Reuse
	if _, err := r.Renewed("device-001", "a1", "хозяин"); !errors.As(err, &reuse) {
		t.Errorf("после перезапуска кража не видна: %v", err)
	}

	expired := start.Add(24 * time.Hour)
	r.Prune(expired.Add(History - time.Second))
	if _, err := r.Renewed("device-001", "a1", "хозяин"); !errors.As(err, &reuse) {
		t.Errorf("история забыта слишком рано: %v", err)
	}
	r.Prune(expired.Add(History))
	if len(r.Access()) != 0 {
		t.Error("клиент без сертификатов и истории не забыт")
	}
}

func TestRenewReplacesCertificate(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	later := start.Add(16 * time.Hour)
	if err := renew(r, "a1", "key-b", cert("device-001", "b2", later), later); err != nil {
		t.Fatal(err)
	}
	if !accepted(r, "device-001", "b2", later) || !accepted(r, "device-001", "a1", later) {
		t.Error("сразу после обновления должны действовать оба сертификата")
	}
	if accepted(r, "device-001", "a1", later.Add(overlap)) {
		t.Error("старый сертификат не погас")
	}
}

func TestRenewalIsRefused(t *testing.T) {
	later := start.Add(time.Hour)
	for name, c := range map[string]struct {
		prepare func(*Registry)
		client  string
		parent  string
		want    error
	}{
		"клиента нет в реестре":      {func(*Registry) {}, "device-009", "a1", ErrUnknown},
		"сертификата нет в реестре":  {func(*Registry) {}, "device-001", "ff", ErrStale},
		"сертификат другого клиента": {func(r *Registry) { r.Enroll(cert("device-002", "c3", start), start) }, "device-001", "c3", ErrStale},
		"старый уже погас":           {func(r *Registry) { r.Enroll(cert("device-001", "b2", start), start) }, "device-001", "a1", ErrStale},
		"клиент отозван":             {func(r *Registry) { r.Revoke("device-001", "", start) }, "device-001", "a1", ErrRevoked},
	} {
		t.Run(name, func(t *testing.T) {
			r := enrolled(t, cert("device-001", "a1", start))
			c.prepare(r)
			if err := renew(r, c.parent, "key", cert(c.client, "new", later), later); !errors.Is(err, c.want) {
				t.Errorf("получено %v, ожидалось %v", err, c.want)
			}
			if accepted(r, c.client, "new", later) {
				t.Error("новый сертификат попал в реестр")
			}
		})
	}
}

func TestRenewalsAreLimited(t *testing.T) {
	r := enrolled(t, cert("device-001", "s0", start))
	var err error
	renewed := 0
	for ; renewed < 20 && err == nil; renewed++ {
		err = renew(r, fmt.Sprintf("s%d", renewed), "key", cert("device-001", fmt.Sprintf("s%d", renewed+1), start), start)
	}
	if !errors.Is(err, ErrTooMany) || renewed != maxAccepted {
		t.Errorf("после %d обновлений подряд: %v", renewed, err)
	}
	// Когда прежние погаснут, обновляться снова можно.
	later := start.Add(overlap)
	if err := renew(r, fmt.Sprintf("s%d", maxAccepted-1), "key", cert("device-001", "x", later), later); err != nil {
		t.Errorf("через %v: %v", overlap, err)
	}
}

// На диске осталась старая копия сертификата. Повторная регистрация не должна вытеснить тот,
// на который устройство уже перешло.
func TestOldCopyDoesNotReplaceRenewed(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	if err := renew(r, "a1", "ключ", cert("device-001", "b2", start), start); err != nil {
		t.Fatal(err)
	}
	if err := r.Enroll(cert("device-001", "a1", start), start); err != nil {
		t.Errorf("пока старый ещё принимается: %v", err)
	}
	later := start.Add(time.Hour)
	if err := renew(r, "b2", "ключ 2", cert("device-001", "c3", later), later); err != nil {
		t.Fatal(err)
	}
	if err := r.Enroll(cert("device-001", "a1", start), later); !errors.Is(err, ErrReplaced) {
		t.Errorf("когда старый погас: %v", err)
	}
	if !accepted(r, "device-001", "c3", later.Add(20*time.Hour)) || accepted(r, "device-001", "a1", later) {
		t.Error("старая копия изменила реестр")
	}
}

func TestExpiredCertificateIsNotEnrolled(t *testing.T) {
	r := New(overlap)
	old := cert("device-001", "a1", start.Add(-25*time.Hour))
	if err := r.Enroll(old, start); !errors.Is(err, ErrExpired) {
		t.Errorf("Enroll: %v", err)
	}
	if err := r.Restore(old, start); !errors.Is(err, ErrExpired) {
		t.Errorf("Restore: %v", err)
	}
	if len(r.Access()) != 0 {
		t.Error("просроченный сертификат попал в реестр")
	}
}

func TestRegistrySurvivesRestart(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start), cert("device-002", "b2", start), cert("device-002", "c3", start))
	r.Revoke("device-001", "украден", start)
	data, err := json.Marshal(r.Save())
	if err != nil {
		t.Fatal(err)
	}
	var saved Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	restored, err := Load(saved, overlap)
	if err != nil {
		t.Fatal(err)
	}
	same := slices.EqualFunc(r.Snapshot(start), restored.Snapshot(start), func(a, b State) bool {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return string(x) == string(y)
	})
	if !same || accepted(restored, "device-001", "a1", start) || !accepted(restored, "device-002", "b2", start) {
		t.Errorf("до: %+v\nпосле: %+v", r.Snapshot(start), restored.Snapshot(start))
	}
}

func TestPruneKeepsRevoked(t *testing.T) {
	r := enrolled(t, cert("old", "a1", start), cert("revoked", "b2", start))
	r.Revoke("revoked", "", start)
	r.Prune(start.Add(23 * time.Hour))
	if len(r.Access()) != 2 {
		t.Error("забыт клиент с действующим сертификатом")
	}
	r.Prune(start.Add(24 * time.Hour))
	if access := r.Access(); len(access) != 1 || !access["revoked"].Revoked {
		t.Errorf("после очистки: %+v", access)
	}
}

func TestDamagedRegistryIsRejected(t *testing.T) {
	valid := record{Certificates: map[string]int64{"a1": 1}, Current: "a1"}
	for name, saved := range map[string]Saved{
		"нет версии":              {Clients: map[string]record{"a": valid}},
		"чужая версия":            {Version: 99},
		"пустое имя":              {Version: 1, Clients: map[string]record{"": valid}},
		"нет текущего":            {Version: 1, Clients: map[string]record{"a": {Certificates: map[string]int64{"a1": 1}, Current: "b2"}}},
		"совсем без сертификатов": {Version: 1, Clients: map[string]record{"a": {}}},
	} {
		if _, err := Load(saved, overlap); err == nil {
			t.Errorf("%s: испорченный реестр принят", name)
		}
	}
}

// keyed - сертификат на ключ key.
func keyed(client, serial, key string, at time.Time) Certificate {
	c := cert(client, serial, at)
	c.Key = key
	return c
}

func bound(t *testing.T) *Registry {
	t.Helper()
	r := enrolled(t, keyed("device-tpm", "a1", "key-a", start))
	if err := r.Bind("device-tpm", TPM{EK: "ek-1", AK: []byte("ak"), Key: "key-a"}); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTPMClientGetsOnlyAttestedKey(t *testing.T) {
	r := bound(t)
	if !r.Access()["device-tpm"].TPM {
		t.Error("политика не видит, что ключ клиента в TPM")
	}
	if err := r.Enroll(keyed("device-tpm", "b2", "key-soft", start), start); !errors.Is(err, ErrNotInTPM) {
		t.Errorf("сертификат на ключ не из TPM: %v", err)
	}
	if err := r.Enroll(keyed("device-tpm", "c3", "key-a", start), start); err != nil {
		t.Errorf("новый сертификат на тот же ключ из TPM: %v", err)
	}
	if r.Access()["device-001"].TPM {
		t.Error("у клиента без TPM признак TPM")
	}
}

func TestBindRules(t *testing.T) {
	r := bound(t)
	if err := r.Bind("device-tpm", TPM{EK: "ek-2", Key: "key-a"}); !errors.Is(err, ErrOtherTPM) {
		t.Errorf("перепривязка к другому TPM: %v", err)
	}
	if err := r.Bind("device-tpm", TPM{EK: "ek-1", AK: []byte("ak-new"), Key: "key-a"}); err != nil {
		t.Errorf("тот же TPM, новый AK: %v", err)
	}
	if err := r.Bind("nobody", TPM{EK: "ek-1"}); !errors.Is(err, ErrUnknown) {
		t.Errorf("привязка неизвестного клиента: %v", err)
	}
	r.Revoke("device-tpm", "проверка", start)
	if err := r.Bind("device-tpm", TPM{EK: "ek-1", Key: "key-b"}); err != nil {
		t.Errorf("новый заверенный ключ отозванного: %v", err)
	}
	if !r.Access()["device-tpm"].Revoked {
		t.Error("привязка вернула отозванного клиента")
	}
}

func TestRenewalMovesTPMKey(t *testing.T) {
	r := bound(t)
	later := start.Add(16 * time.Hour)
	if err := renew(r, "a1", "key-b", keyed("device-tpm", "b2", "key-b", later), later); err != nil {
		t.Fatal(err)
	}
	if tpm, _ := r.Bound("device-tpm"); tpm.Key != "key-b" {
		t.Errorf("после обновления заверен ключ %s", tpm.Key)
	}
	// Прежний ключ больше не заверен: сертификат на него администратору не выпустить.
	if err := r.Enroll(keyed("device-tpm", "c3", "key-a", later), later); !errors.Is(err, ErrNotInTPM) {
		t.Errorf("сертификат на прежний ключ: %v", err)
	}
}

func TestRestoreKeepsTPM(t *testing.T) {
	r := bound(t)
	r.Revoke("device-tpm", "проверка", start)
	if err := r.Restore(keyed("device-tpm", "b2", "key-soft", start), start); !errors.Is(err, ErrNotInTPM) {
		t.Errorf("возврат с ключом не из TPM: %v", err)
	}
	if err := r.Restore(keyed("device-tpm", "c3", "key-a", start), start); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Bound("device-tpm"); !ok {
		t.Error("после возврата пропала привязка к TPM")
	}
}

func TestTPMSurvivesRestart(t *testing.T) {
	r := bound(t)
	data, err := json.Marshal(r.Save())
	if err != nil {
		t.Fatal(err)
	}
	var saved Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	restored, err := Load(saved, overlap)
	if err != nil {
		t.Fatal(err)
	}
	if tpm, ok := restored.Bound("device-tpm"); !ok || tpm.EK != "ek-1" || string(tpm.AK) != "ak" || tpm.Key != "key-a" {
		t.Errorf("после перезапуска: %+v", tpm)
	}
}
