package api

import (
	"context"
	"errors"

	"github.com/Busnes-app/kypost-server/backend/internal/config"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// msgOOOConfirm refuses any agent out-of-office change other than turning the
// reply off: every other change needs the user's own confirmation, which an
// agent token cannot give.
const msgOOOConfirm = "agents can only turn the out-of-office reply off; the user changes it in KyPost"

type oooAgentView struct {
	Enabled      bool   `json:"enabled"`
	Active       bool   `json:"active"`
	Start        string `json:"start,omitempty"`
	End          string `json:"end,omitempty"`
	TimeZone     string `json:"time_zone,omitempty"`
	LocalMessage string `json:"local_message"`
	Remote       string `json:"remote" jsonschema:"off, on or contacts; agents cannot change it"`
}

func (t mcpTools) oooAgentView(o config.OutOfOffice) oooAgentView {
	v := t.s.oooView(t.caller.user.ID, o)
	return oooAgentView{Enabled: v.Enabled, Active: v.Active, Start: v.Start, End: v.End, TimeZone: v.TimeZone, LocalMessage: v.LocalMessage, Remote: v.Remote}
}

func (t mcpTools) getOutOfOffice(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, oooAgentView, error) {
	o, err := t.s.loadOutOfOffice(t.caller.user.ID)
	if err != nil {
		return nil, oooAgentView{}, errors.New("settings unavailable")
	}
	return nil, t.oooAgentView(o), nil
}

type setOOOIn struct {
	Enabled      bool    `json:"enabled" jsonschema:"must be false; agents can only turn the reply off"`
	Start        *string `json:"start,omitempty" jsonschema:"omitted or equal to the current value; agents cannot change it"`
	End          *string `json:"end,omitempty" jsonschema:"omitted or equal to the current value; agents cannot change it"`
	TimeZone     *string `json:"time_zone,omitempty" jsonschema:"omitted or equal to the current value; agents cannot change it"`
	LocalMessage *string `json:"local_message,omitempty" jsonschema:"omitted or equal to the current value; agents cannot change it"`
}

// setOutOfOffice routes through the same unconfirmed saveOOO path the web uses:
// an agent may only turn the reply off with every other field unchanged.
func (t mcpTools) setOutOfOffice(ctx context.Context, _ *mcp.CallToolRequest, in setOOOIn) (*mcp.CallToolResult, oooAgentView, error) {
	if !t.caller.canOrganize() {
		return nil, oooAgentView{}, errors.New(msgReadOnly)
	}
	if ok, _ := t.s.accountWriteLimiter.allow(t.caller.user.ID); !ok {
		return nil, oooAgentView{}, errors.New(msgSlowDown)
	}
	saved, err := t.s.saveOOO(t.caller.user.ID, true, func(prev config.OutOfOffice) (config.OutOfOffice, error) {
		next := prev
		next.Enabled = in.Enabled
		for dst, src := range map[*string]*string{&next.Start: in.Start, &next.End: in.End, &next.TimeZone: in.TimeZone, &next.LocalMessage: in.LocalMessage} {
			if src != nil {
				*dst = *src
			}
		}
		return next, nil
	})
	if err != nil {
		switch {
		case errors.Is(err, errOOOConfirm) || (errors.Is(err, errOOOInput) && in.Enabled):
			return nil, oooAgentView{}, errors.New(msgOOOConfirm)
		case errors.Is(err, errOOOInput):
			return nil, oooAgentView{}, err
		default:
			return nil, oooAgentView{}, errors.New("settings unavailable")
		}
	}
	t.s.syncOOOCalendar(ctx, t.caller.user.ID, saved)
	t.s.syncOOOMessages(ctx, t.caller.user.ID, saved)
	t.log("out_of_office", "1", "0")
	return nil, t.oooAgentView(saved), nil
}
