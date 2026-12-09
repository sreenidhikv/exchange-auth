package repository

import (
	"context"
	"strings"

	"github.com/coindcx/dcx-auth-go/internal/dao"
	"github.com/coindcx/dcx-auth-go/internal/domain"
)

// LeadRepository persists signup funnel leads.
type LeadRepository interface {
	UpsertSignupLead(ctx context.Context, lead *domain.Lead) error
	MarkLeadVerified(ctx context.Context, email, userID, source string) error
}

type leadRepository struct {
	leadDAO *dao.LeadDAO
}

func NewLeadRepository(leadDAO *dao.LeadDAO) LeadRepository {
	return &leadRepository{leadDAO: leadDAO}
}

func (repo *leadRepository) UpsertSignupLead(ctx context.Context, lead *domain.Lead) error {
	lead.Email = strings.ToLower(strings.TrimSpace(lead.Email))
	if lead.Country == "" {
		lead.Country = "IN"
	}
	if lead.Status == "" {
		lead.Status = domain.LeadStatusInit
	}
	return repo.leadDAO.UpsertByEmail(ctx, lead)
}

func (repo *leadRepository) MarkLeadVerified(ctx context.Context, email, userID, _ string) error {
	email = strings.ToLower(strings.TrimSpace(email))
	return repo.leadDAO.MarkVerifiedByEmail(ctx, email, userID)
}
