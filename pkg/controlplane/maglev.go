package controlplane

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
)

const MaglevSize = 65537

func fillMaglevMap(m *ebpf.Map, slotIDs []uint32) error {
	if len(slotIDs) != MaglevSize {
		return fmt.Errorf("invalid Maglev table size: got %d, want %d", len(slotIDs), MaglevSize)
	}

	keys := make([]uint32, MaglevSize)
	for i := range keys {
		keys[i] = uint32(i)
	}

	if _, err := m.BatchUpdate(keys, slotIDs, nil); err == nil {
		return nil
	} else if !errors.Is(err, ebpf.ErrNotSupported) {
		return fmt.Errorf("batch update Maglev map: %w", err)
	}

	for i, backendID := range slotIDs {
		key := uint32(i)
		if err := m.Update(&key, &backendID, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("update Maglev slot %d: %w", i, err)
		}
	}
	return nil
}

func InitializeMaglev(tableA, activeMap *ebpf.Map, slotIDs []uint32) error {
	if err := fillMaglevMap(tableA, slotIDs); err != nil {
		return err
	}
	key := uint32(0)
	active := uint32(0)
	if err := activeMap.Update(&key, &active, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("activate initial Maglev table: %w", err)
	}
	return nil
}

func PublishMaglev(tableA, tableB, activeMap *ebpf.Map, slotIDs []uint32) error {
	key := uint32(0)
	var active uint32
	if err := activeMap.Lookup(&key, &active); err != nil {
		return fmt.Errorf("read active Maglev index: %w", err)
	}
	if active > 1 {
		return fmt.Errorf("invalid active Maglev index: %d", active)
	}
	inactive := uint32(1) - active
	target := tableA
	if inactive == 1 {
		target = tableB
	}

	if err := fillMaglevMap(target, slotIDs); err != nil {
		return fmt.Errorf("fill inactive Maglev table %d: %w", inactive, err)
	}
	if err := activeMap.Update(&key, &inactive, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("flip active Maglev index to %d: %w", inactive, err)
	}
	return nil
}