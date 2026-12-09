package assessment //nolint:testpackage // white-box tests require access to unexported types

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStrategy_ForMap(t *testing.T) {
	t.Parallel()

	tests := []struct {
		strategy strategy
		want     bool
	}{
		{strategyKey, false},
		{strategyOverwrite, false},
		{strategyPreserve, false},
		{strategyMapReplace, true},
		{strategyMapPreserve, true},
		{strategyStruct, false},
	}

	for _, tt := range tests {
		t.Run(tt.strategy.String(), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.strategy.isForMap())
		})
	}
}

func TestParseTag(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input string
		want  strategy
		ok    bool
	}{
		{"key", strategyKey, true},
		{"overwrite", strategyOverwrite, true},
		{"preserve", strategyPreserve, true},
		{"map,replace", strategyMapReplace, true},
		{"map,preserve", strategyMapPreserve, true},
		{"struct", strategyStruct, true},
		{"invalid", 0, false},
		{"", 0, false},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()

			got, ok := parseTag(tt.input)
			assert.Equal(t, tt.ok, ok)
			if ok {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

func TestExtractMergeFields(t *testing.T) {
	t.Parallel()

	type testItem struct {
		ID       string  `json:"id"        merge:"key"`
		Name     string  `json:"name"      merge:"overwrite"`
		Score    float64 `json:"score"     merge:"overwrite"`
		UserNote string  `json:"user_note" merge:"preserve"`
	}

	want := []mergeField{
		{Name: "ID", JSONName: "id", Strategy: strategyKey, Index: 0},
		{Name: "Name", JSONName: "name", Strategy: strategyOverwrite, Index: 1},
		{Name: "Score", JSONName: "score", Strategy: strategyOverwrite, Index: 2},
		{Name: "UserNote", JSONName: "user_note", Strategy: strategyPreserve, Index: 3},
	}

	got := extractMergeFields(reflect.TypeFor[testItem]())

	assert.Equal(t, want, got)
}

func TestNewMergeSpec_RegistersStructFields(t *testing.T) {
	t.Parallel()

	spec := newMergeSpec[testWithStruct]()

	want := []mergeField{
		{Name: "Auto", JSONName: "auto", Strategy: strategyOverwrite, Index: 0},
		{Name: "Manual", JSONName: "manual", Strategy: strategyPreserve, Index: 1},
	}
	assert.Equal(t, want, spec.valueFieldsFor(reflect.TypeFor[testSplitValue]()))
}

func TestNewMergeSpec_PanicsOnUntaggedStructField(t *testing.T) {
	t.Parallel()

	type inner struct {
		Auto    string `json:"auto"    merge:"overwrite"`
		Missing string `json:"missing"`
	}
	type root struct {
		ID    string `json:"id"    merge:"key"`
		Inner inner  `json:"inner" merge:"struct"`
	}

	assert.PanicsWithValue(t, "inner field Missing missing merge tag", func() { newMergeSpec[root]() })
}

func TestNewMergeSpec_PanicsOnUnsupportedNestedStrategy(t *testing.T) {
	t.Parallel()

	type withKey struct {
		ID string `json:"id" merge:"key"`
	}
	type withMap struct {
		Items map[string]testMapValue `json:"items" merge:"map,preserve"`
	}
	type rootKey struct {
		Inner withKey `json:"inner" merge:"struct"`
	}
	type rootMap struct {
		Inner withMap `json:"inner" merge:"struct"`
	}

	assert.PanicsWithValue(t,
		"value type withKey field ID uses unsupported nested strategy key",
		func() { newMergeSpec[rootKey]() })
	assert.PanicsWithValue(t,
		"value type withMap field Items uses unsupported nested strategy map,preserve",
		func() { newMergeSpec[rootMap]() })
}

func TestNewMergeSpec_PanicsOnStructTagForNonStruct(t *testing.T) {
	t.Parallel()

	type root struct {
		Name string `json:"name" merge:"struct"`
	}

	assert.PanicsWithValue(t, "root field Name tagged as struct but is string", func() { newMergeSpec[root]() })
}
