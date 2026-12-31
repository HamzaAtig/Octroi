package catalogue

import (
	"cmp"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	data "github.com/HamzaAtig/Octroi/engine/engine"
)

var (
	nameShape       = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$`)
	capabilityShape = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// The closed lists of a pack.
var (
	Severities = []string{"critical", "high", "medium", "low"}
	Stages     = []string{"discover", "checks"}
	Kinds      = []string{"code", "http"}
)

// Catalogue is every pack, as one. What the rest of the engine reads.
type Catalogue struct {
	Layers       Ordered[*Layer]
	Technologies []Technology
	Services     []Service
	References   Ordered[Reference]
	Groups       Ordered[*Group]
	Checks       []*Check
	Chains       []Chain
	Capabilities Ordered[*Text] // the text of each capability
	Paths        Ordered[*Text] // the title of each chain
	Frameworks   Ordered[Framework]
}

// Source is a place packs are read from: a folder of the machine, or the files of the engine.
type Source struct {
	Files fs.FS
	Dir   string
}

// Shipped is the catalogue the engine carries.
func Shipped() Source { return Source{data.Files, "packs"} }

// Load reads the packs of the engine.
func Load() (*Catalogue, error) { return LoadFrom(data.Files, "frameworks.json", Shipped()) }

// LoadFrom reads every pack of the sources, in the order of their file names, and checks the whole.
func LoadFrom(frameworks fs.FS, frameworksPath string, sources ...Source) (*Catalogue, error) {
	catalogue := &Catalogue{}
	if err := catalogue.readFrameworks(frameworks, frameworksPath); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, source := range sources {
		entries, err := fs.ReadDir(source.Files, source.Dir)
		if err != nil {
			return nil, fault(source.Dir, "not a folder of packs: %v", err)
		}
		for _, entry := range entries { // ReadDir sorts by file name
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			raw, err := fs.ReadFile(source.Files, path.Join(source.Dir, entry.Name()))
			if err != nil {
				return nil, fault(entry.Name(), "not read: %v", err)
			}
			var one pack
			if err := strict(raw, &one); err != nil {
				return nil, fault(entry.Name(), "not a pack: %v", err)
			}
			if err := catalogue.add(&one, entry.Name(), seen); err != nil {
				return nil, err
			}
		}
	}
	if err := catalogue.verify(); err != nil {
		return nil, err
	}
	return catalogue, nil
}

func (c *Catalogue) readFrameworks(files fs.FS, path string) error {
	raw, err := fs.ReadFile(files, path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fault(path, "not read: %v", err)
	}
	var file struct {
		About      string             `json:"about"`
		Frameworks Ordered[Framework] `json:"frameworks"`
	}
	if err := strict(raw, &file); err != nil {
		return fault(path, "%v", err)
	}
	for _, name := range file.Frameworks.Keys {
		framework := file.Frameworks.At[name]
		where := "frameworks." + name
		if !strings.HasPrefix(framework.URL, "https://") || framework.Title == "" || framework.Checked == "" {
			return fault(where, "a title, an https url, and how its entries were checked")
		}
		for _, id := range framework.Entries.Keys {
			entry := framework.Entries.At[id]
			if entry.Title == "" || (entry.URL != "" && !strings.HasPrefix(entry.URL, "https://")) {
				return fault(where+"."+id, "a title, and an https url when it has its own page")
			}
		}
	}
	c.Frameworks = file.Frameworks
	return nil
}

func named(value, where string) error {
	if !nameShape.MatchString(value) || len(value) > 60 {
		return fault(where, "an id in lower case, with dots or hyphens")
	}
	return nil
}

func (c *Catalogue) add(one *pack, where string, seen map[string]bool) error {
	if err := named(one.Pack, where+".pack"); err != nil {
		return err
	}
	if seen[one.Pack] {
		return fault(where, "the pack %s is read twice", one.Pack)
	}
	seen[one.Pack] = true
	if one.Layer == nil {
		return fault(where+".layer", "an object")
	}
	layerID := one.Layer.ID
	if err := named(layerID, where+".layer.id"); err != nil {
		return err
	}
	known, ok := c.Layers.Get(layerID)
	if !ok {
		known = &Layer{ID: layerID}
		c.Layers.Set(layerID, known)
	}
	if one.Layer.Title != nil {
		if known.Title != nil {
			return fault(where, "the layer %s already has its title", layerID)
		}
		if err := one.Layer.Title.both(where + ".layer.title"); err != nil {
			return err
		}
		order := 99
		if one.Layer.Order != nil {
			order = *one.Layer.Order
		}
		known.Title, known.Order, known.Always, known.Play = one.Layer.Title, &order, one.Layer.Always, one.Layer.Play
	}
	for _, tech := range one.Technologies {
		if err := named(tech.ID, where+".technologies.id"); err != nil {
			return err
		}
		if err := tech.Adds.both(where + "." + tech.ID + ".adds"); err != nil {
			return err
		}
		if tech.Label.empty() || slices.ContainsFunc(c.Technologies, func(t Technology) bool { return t.ID == tech.ID }) {
			return fault(where, "the technology %s needs a label and must be new", tech.ID)
		}
		c.Technologies = append(c.Technologies, Technology{tech.ID, tech.Label, layerID, tech.Adds})
	}
	for _, service := range one.Services {
		if err := named(service.ID, where+".services.id"); err != nil {
			return err
		}
		if err := service.Label.both(where + ".services." + service.ID + ".label"); err != nil {
			return err
		}
		if err := service.Hint.both(where + ".services." + service.ID + ".hint"); err != nil {
			return err
		}
		if slices.ContainsFunc(c.Services, func(s Service) bool { return s.ID == service.ID }) {
			return fault(where, "the service %s is written twice", service.ID)
		}
		c.Services = append(c.Services, Service{service.ID, service.Label, service.Hint, layerID})
	}
	for _, ref := range one.References.Keys {
		source := one.References.At[ref]
		if source.Title == "" || !strings.HasPrefix(source.URL, "https://") {
			return fault(where+".references."+ref, "a title and an https url")
		}
		c.References.Set(ref, source)
	}
	for _, tag := range one.Groups.Keys {
		if c.Groups.Has(tag) {
			return fault(where, "the group %s is written twice", tag)
		}
		g := one.Groups.At[tag]
		c.Groups.Set(tag, &Group{Title: g.Title, Goal: g.Goal, How: g.How, Attack: g.Attack, Control: g.Control, Fix: g.Fix,
			Limits: g.Limits, Severity: g.Severity, Family: g.Family, Read: g.Read, Maps: g.Maps, FixBy: g.FixBy,
			Checks: g.Checks, Layer: layerID})
	}
	for _, written := range one.Checks {
		check := &Check{ID: written.ID, Group: written.Group, Stage: "checks", Needs: written.Needs, SelectedBy: written.SelectedBy,
			Kind: "code", Optional: written.Optional, Request: written.Request, Rules: written.Rules,
			Unreachable: written.Unreachable, Layer: layerID, Pack: one.Pack}
		if written.Stage != nil {
			check.Stage = *written.Stage
		}
		if written.Kind != nil {
			check.Kind = *written.Kind
		}
		c.Checks = append(c.Checks, check)
	}
	for _, capability := range one.Capabilities.Keys {
		if c.Capabilities.Has(capability) {
			return fault(where, "the capability %s is written twice", capability)
		}
		if !capabilityShape.MatchString(capability) {
			return fault(where+".capabilities", "a name in lower case, with underscores")
		}
		text := one.Capabilities.At[capability]
		if err := text.both(where + ".capabilities." + capability); err != nil {
			return err
		}
		c.Capabilities.Set(capability, text)
	}
	for _, chain := range one.Chains {
		if err := chain.Title.both(where + ".chains." + chain.ID + ".title"); err != nil {
			return err
		}
		c.Paths.Set(chain.ID, chain.Title)
		c.Chains = append(c.Chains, chain)
	}
	return nil
}

// verify checks what can only be checked once every pack is read: a name used in one must exist
// in another.
func (c *Catalogue) verify() error {
	technologies := map[string]bool{}
	for _, tech := range c.Technologies {
		technologies[tech.ID] = true
	}
	for _, id := range c.Layers.Keys {
		if c.Layers.At[id].Title == nil {
			return fault("layers", "the layer %s has no title in any pack", id)
		}
	}
	for _, tag := range c.Groups.Keys {
		group := c.Groups.At[tag]
		where := "groups." + tag
		for _, one := range []struct {
			name string
			text *Text
		}{{"title", group.Title}, {"goal", group.Goal}, {"how", group.How}, {"attack", group.Attack}, {"control", group.Control}, {"fix", group.Fix}} {
			if err := one.text.both(where + "." + one.name); err != nil {
				return err
			}
		}
		if group.Limits != nil {
			if err := group.Limits.both(where + ".limits"); err != nil {
				return err
			}
		}
		if !slices.Contains(Severities, group.Severity) || group.Family == nil {
			return fault(where, "a severity among %v and a family", Severities)
		}
		if len(group.Read) == 0 || slices.ContainsFunc(group.Read, func(ref string) bool { return ref == "" || !c.References.Has(ref) }) {
			return fault(where+".read", "at least one source, each among the references")
		}
		for _, tech := range group.FixBy.Keys {
			if err := group.FixBy.At[tech].both(where + ".fixBy." + tech); err != nil {
				return err
			}
			if !technologies[tech] {
				return fault(where+".fixBy", "unknown technology %s", tech)
			}
		}
		if len(group.Checks.Keys) == 0 {
			return fault(where, "the name of each of its verdicts")
		}
		for _, key := range group.Checks.Keys {
			if err := group.Checks.At[key].both(where + ".checks." + key); err != nil {
				return err
			}
		}
		for _, name := range group.Maps.Keys {
			framework, known := c.Frameworks.Get(name)
			if !known || slices.ContainsFunc(group.Maps.At[name], func(id string) bool { return !framework.Entries.Has(id) }) {
				return fault(where+".maps."+name, "only entries of frameworks.json")
			}
		}
	}
	ids, played := map[string]bool{}, map[string]bool{}
	for _, check := range c.Checks {
		where := "checks." + check.ID
		if err := named(check.ID, where); err != nil {
			return err
		}
		if ids[check.ID] {
			return fault(where, "written twice")
		}
		ids[check.ID] = true
		group, known := c.Groups.Get(check.Group)
		if !known || group.Layer != check.Layer {
			return fault(where, "its group must be a group of its layer")
		}
		if !slices.Contains(Stages, check.Stage) || !slices.Contains(Kinds, check.Kind) {
			return fault(where, "stage among %v, kind among %v, optional true or false", Stages, Kinds)
		}
		if slices.ContainsFunc(check.SelectedBy, func(tech string) bool { return !technologies[tech] }) {
			return fault(where+".selectedBy", "unknown technology")
		}
		if slices.Contains(check.Needs, "") {
			return fault(where+".needs", "a list of names")
		}
		if check.Kind == "http" {
			if err := check.validate(group, technologies, where); err != nil {
				return err
			}
		} else if check.Request != nil || check.Rules != nil || check.Unreachable != nil {
			return fault(where, "request and rules belong to the http kind")
		}
		played[check.Group] = true
	}
	for _, tag := range c.Groups.Keys {
		if !played[tag] {
			return fault("groups", "a text and no check: %s", tag)
		}
	}
	chains := map[string]bool{}
	for _, chain := range c.Chains {
		where := "chains." + chain.ID
		if err := named(chain.ID, where); err != nil {
			return err
		}
		if chains[chain.ID] || slices.ContainsFunc(chain.Techs, func(tech string) bool { return !technologies[tech] }) {
			return fault(where, "a new id, and technologies of the catalogue")
		}
		chains[chain.ID] = true
		if len(chain.Links) < 2 {
			return fault(where, "at least two links")
		}
		for _, link := range chain.Links {
			if !c.Capabilities.Has(link.Cap) {
				return fault(where, "unknown capability %s", link.Cap)
			}
			if !slices.ContainsFunc(c.Groups.Keys, func(tag string) bool { return tag == link.By || strings.HasPrefix(tag, link.By+".") }) {
				return fault(where, "no group grants by %s", link.By)
			}
		}
	}
	return nil
}

// Written lists the layers that hold checks, in the order they are played.
func (c *Catalogue) Written() []string {
	held := map[string]bool{}
	for _, check := range c.Checks {
		held[check.Layer] = true
	}
	layers := []*Layer{}
	for _, id := range c.Layers.Keys {
		if held[id] {
			layers = append(layers, c.Layers.At[id])
		}
	}
	place := func(layer *Layer) int {
		if layer.Play != nil {
			return *layer.Play
		}
		return 99
	}
	slices.SortStableFunc(layers, func(a, b *Layer) int {
		return cmp.Or(cmp.Compare(place(a), place(b)), cmp.Compare(*a.Order, *b.Order))
	})
	ids := make([]string, len(layers))
	for i, layer := range layers {
		ids[i] = layer.ID
	}
	return ids
}

// Always lists the layers played in every campaign.
func (c *Catalogue) Always() []string {
	always := []string{}
	for _, id := range c.Written() {
		if c.Layers.At[id].Always {
			always = append(always, id)
		}
	}
	return always
}

// Ordered returns the checks in the order they are played: by layer, then as their pack wrote them.
func (c *Catalogue) Ordered() []*Check {
	place := map[string]int{}
	for i, layer := range c.Written() {
		place[layer] = i
	}
	checks := slices.Clone(c.Checks)
	slices.SortStableFunc(checks, func(a, b *Check) int { return cmp.Compare(place[a.Layer], place[b.Layer]) })
	return checks
}

// Name is the English name of one verdict of a group: what a result file calls it.
func (c *Catalogue) Name(group, key string) string {
	if g, ok := c.Groups.Get(group); ok {
		if text, ok := g.Checks.Get(key); ok {
			return text.En
		}
	}
	return ""
}
