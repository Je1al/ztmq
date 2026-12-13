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

func TestRenewReplacesCertificate(t *testing.T) {
	r := enrolled(t, cert("device-001", "a1", start))
	later := start.Add(16 * time.Hour)
	if err := r.Renew("a1", cert("device-001", "b2", later), later); err != nil {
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
			if err := r.Renew(c.parent, cert(c.client, "new", later), later); !errors.Is(err, c.want) {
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
		err = r.Renew(fmt.Sprintf("s%d", renewed), cert("device-001", fmt.Sprintf("s%d", renewed+1), start), start)
	}
	if !errors.Is(err, ErrTooMany) || renewed != maxAccepted {
		t.Errorf("после %d обновлений подряд: %v", renewed, err)
	}
	// Когда прежние погаснут, обновляться снова можно.
	later := start.Add(overlap)
	if err := r.Renew(fmt.Sprintf("s%d", maxAccepted-1), cert("device-001", "x", later), later); err != nil {
		t.Errorf("через %v: %v", overlap, err)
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
