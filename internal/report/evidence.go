package report

import (
	"bytes"
	"fmt"

	"github.com/changkevin51/ghostid/internal/policy"
)

func renderStatement(buf *bytes.Buffer, statements map[string]policy.Statement, reports []policy.StatementResult, at, effect string) error {
	st, ok := statements[at]
	if !ok {
		return fmt.Errorf("policy statement %s cannot be resolved", quote(at))
	}
	var recorded *policy.StatementResult
	for i := range reports {
		if reports[i].Statement == at {
			recorded = &reports[i]
			break
		}
	}
	if recorded == nil || recorded.Effect != effect || st.Effect != effect || !recorded.Match {
		return fmt.Errorf("policy statement %s lacks matching %s evidence", quote(at), quote(effect))
	}
	if len(recorded.Checks) != len(st.Clauses)+1 {
		return fmt.Errorf("policy statement %s has incomplete checks", quote(at))
	}
	provider := recorded.Checks[0]
	if st.ProviderPointer == "" || provider.Pointer != st.ProviderPointer || provider.Field != "providerArn" || provider.Operator != "" || len(provider.Alternatives) != 0 || !provider.Match {
		return fmt.Errorf("provider check %s cannot be resolved in statement %s", quote(provider.Pointer), quote(at))
	}
	fmt.Fprintf(buf, "  policy %s: effect=%s match=%t; provider and all clauses (AND)\n", quote(at), recorded.Effect, recorded.Match)
	fmt.Fprintf(buf, "    providerArn: policy %s value=%s match=%t\n", quote(provider.Pointer), quote(st.Provider), provider.Match)
	for i, cl := range st.Clauses {
		c := recorded.Checks[i+1]
		if err := renderClause(buf, cl, c); err != nil {
			return err
		}
	}
	return nil
}

func renderClause(buf *bytes.Buffer, cl policy.Clause, c policy.Check) error {
	if c.Pointer != cl.Pointer || c.Field != cl.Field || c.Operator != cl.Operator || !c.Match {
		return fmt.Errorf("condition check %s cannot be resolved as a matching clause", quote(c.Pointer))
	}
	if (cl.Field != "aud" && cl.Field != "sub") || (cl.Operator != "StringEquals" && cl.Operator != "StringLike") {
		return fmt.Errorf("unexpected condition field/operator %s/%s", quote(cl.Field), quote(cl.Operator))
	}
	if cl.Array {
		if len(cl.Values) == 0 || len(c.Alternatives) != len(cl.Values) {
			return fmt.Errorf("condition %s has incomplete alternatives", quote(cl.Pointer))
		}
		fmt.Fprintf(buf, "    %s %s: policy %s match=%t; alternatives (OR)\n", c.Field, c.Operator, quote(c.Pointer), c.Match)
		for i, value := range cl.Values {
			alternative := c.Alternatives[i]
			if alternative.Pointer != value.Pointer {
				return fmt.Errorf("alternative %s cannot be resolved in condition %s", quote(alternative.Pointer), quote(cl.Pointer))
			}
			fmt.Fprintf(buf, "      policy %s value=%s match=%t\n", quote(alternative.Pointer), quote(value.Text), alternative.Match)
		}
	} else {
		if len(cl.Values) != 1 || cl.Values[0].Pointer != c.Pointer || len(c.Alternatives) != 0 {
			return fmt.Errorf("scalar condition %s cannot be resolved", quote(c.Pointer))
		}
		fmt.Fprintf(buf, "    %s %s: policy %s value=%s match=%t\n", c.Field, c.Operator, quote(c.Pointer), quote(cl.Values[0].Text), c.Match)
	}
	return nil
}
