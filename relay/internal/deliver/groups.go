package deliver

import (
	"context"
	"fmt"
	"strings"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

const groupPrefix = "node-relay."

// Groups are the workers' consumer groups, in the Kafka that opts reach.
type Groups struct{ Kafka []kgo.Opt }

// Nodes is the nodes that have a group.
func (g Groups) Nodes(ctx context.Context) ([]string, error) {
	var out []string
	err := g.admin(func(c *kadm.Client) error {
		all, err := c.ListGroups(ctx)
		for _, name := range all.Groups() {
			if node, ok := strings.CutPrefix(name, groupPrefix); ok {
				out = append(out, node)
			}
		}
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list the consumer groups: %w", err)
	}
	return out, nil
}

// Delete deletes node's group, and with it its place in the topics. Kafka refuses
// while a worker is in the group.
func (g Groups) Delete(ctx context.Context, node string) error {
	err := g.admin(func(c *kadm.Client) error {
		resp, err := c.DeleteGroups(ctx, groupPrefix+node)
		if err != nil {
			return err
		}
		return resp.Error()
	})
	if err != nil {
		return fmt.Errorf("delete the consumer group of node %s: %w", node, err)
	}
	return nil
}

func (g Groups) admin(f func(*kadm.Client) error) error {
	c, err := kgo.NewClient(g.Kafka...)
	if err != nil {
		return err
	}
	defer c.Close()
	return f(kadm.NewClient(c))
}
