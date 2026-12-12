package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Je1al/ztmq/identity-service/internal/registry"
)

// Store хранит реестр в файле.
type Store struct {
	Path string
}

// Load читает реестр. Если файла нет, это первый запуск. Если файл испорчен, возвращает
// ошибку: в нём могли пропасть отзывы.
func (s Store) Load(overlap time.Duration) (*registry.Registry, error) {
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return registry.New(overlap), nil
	}
	if err != nil {
		return nil, err
	}
	var saved registry.Saved
	if err := json.Unmarshal(data, &saved); err != nil {
		return nil, fmt.Errorf("реестр %s испорчен: %w", s.Path, err)
	}
	loaded, err := registry.Load(saved, overlap)
	if err != nil {
		return nil, fmt.Errorf("реестр %s испорчен: %w", s.Path, err)
	}
	return loaded, nil
}

// Save записывает реестр так, чтобы сбой посреди записи не испортил прежний файл:
// сначала новый файл рядом, потом замена одним действием.
func (s Store) Save(saved registry.Saved) error {
	data, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(s.Path), ".registry-*")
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
