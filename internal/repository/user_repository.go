package repository

import (
	"context"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/dao"
	"github.com/coindcx/dcx-auth-go/internal/domain"
)

// UserRepository is the domain-facing user lookup API.
type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
}

type userRepository struct {
	userDAO *dao.UserDAO
}

func NewUserRepository(userDAO *dao.UserDAO) UserRepository {
	return &userRepository{userDAO: userDAO}
}

func (repo *userRepository) FindByEmail(ctx context.Context, email string) (*domain.User, error) {
	normalizedEmail := strings.ToLower(strings.TrimSpace(email))
	return repo.userDAO.FindByEmailNormalized(ctx, normalizedEmail)
}
