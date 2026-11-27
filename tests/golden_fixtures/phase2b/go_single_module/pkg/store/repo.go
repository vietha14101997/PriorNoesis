package store

type Store interface {
	Load(id string) string
}

type BaseRepo struct{}

func (b *BaseRepo) Ping() bool {
	return ΩmegaTag() != ""
}

type MemStore struct {
	*BaseRepo
}

func (m *MemStore) Load(id string) string {
	_ = DefaultTimeout
	return id + ΩmegaTag()
}

var _ Store = (*MemStore)(nil)

func ΩmegaTag() string {
	return ǅedInternal() + λlocal()
}

func ǅedInternal() string {
	return "lt_unexported"
}

func λlocal() string {
	return "ll_unexported"
}

const DefaultTimeout = 30
