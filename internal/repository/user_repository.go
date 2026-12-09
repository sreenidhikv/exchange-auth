package repository

import (
	"context"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/dao"
	"github.com/coindcx/dcx-auth-go/internal/domain"
	"github.com/coindcx/dcx-auth-go/internal/dto"
	"github.com/google/uuid"
)

// UserRepository is the domain-facing user lookup/create API.
type UserRepository interface {
	FindByEmail(ctx context.Context, email string) (*domain.User, error)
	CreateVerifiedFromDraft(ctx context.Context, draft dto.SignupDraft) (*domain.User, error)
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

func (repo *userRepository) CreateVerifiedFromDraft(ctx context.Context, draft dto.SignupDraft) (*domain.User, error) {
	normalizedEmail := strings.ToLower(strings.TrimSpace(draft.Email))
	user := &domain.User{
		ID:              uuid.NewString(),
		Email:           normalizedEmail,
		EmailNormalized: normalizedEmail,
		PasswordHash:    draft.PasswordHash,
		FirstName:       strings.TrimSpace(draft.FirstName),
		LastName:        strings.TrimSpace(draft.LastName),
		AccountVerified: true,
	}
	if err := repo.userDAO.Create(ctx, user); err != nil {
		return nil, err
	}
	return user, nil
}
