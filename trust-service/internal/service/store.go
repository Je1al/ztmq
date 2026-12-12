package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Je1al/ztmq/trust-service/internal/trust"
)

const (
	// saveInterval - как часто сохраняется накопленное: рост доверия и норма.
	saveInterval = 10 * time.Second
	// saveSpacing - наименьший промежуток между записями. Под атакой доверие падает много раз
	// подряд, и без него диск был бы занят постоянно. Столько же может потеряться при аварии,
	// поэтому промежуток короткий.
	saveSpacing = 100 * time.Millisecond
)

// Store хранит состояние модели в файле.
type Store struct {
	Path string
}

// Load читает состояние. Если файла нет, это первый запуск, и модель пустая. Если файл
// испорчен, возвращает ошибку: молча начать заново значило бы снять все карантины.
func (s Store) Load(cfg trust.Config) (*trust.Engine, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return trust.New(cfg), nil
	}
	if err != nil {
		return nil, err
	}
	var saved trust.Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("состояние %s испорчено: %w", s.Path, err)
	}
	engine, err := trust.Restore(cfg, saved)
	if err != nil {
		return nil, fmt.Errorf("состояние %s испорчено: %w", s.Path, err)
	}
	return engine, nil
}

// Save записывает состояние так, чтобы сбой посреди записи не испортил прежний файл:
// сначала новый файл рядом, потом замена одним действием.
func (s Store) Save(saved trust.Saved) error {
	data, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(s.Path), ".state-*")
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(file.Name(), s.Path)
	}
	if err != nil {
		os.Remove(file.Name())
	}
	return err
}

// KeepState сохраняет состояние при снижении доверия сразу, остальное раз в saveInterval,
// и последний раз при остановке. Ошибка записи не останавливает сервис.
func (s *Service) KeepState(ctx context.Context, store Store) error {
	ticker := time.NewTicker(saveInterval)
	defer ticker.Stop()
	save := func() {
		if err := store.Save(s.saved()); err != nil {
			s.log.Error("состояние не сохранено", "error", err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			save()
			return nil
		case <-s.unsaved:
		case <-ticker.C:
		}
		save()
		select {
		case <-ctx.Done():
		case <-time.After(saveSpacing):
		}
	}
}

func (s *Service) saved() trust.Saved {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.engine.Save()
}
