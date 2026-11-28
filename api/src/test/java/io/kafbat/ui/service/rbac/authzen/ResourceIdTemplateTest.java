package io.kafbat.ui.service.rbac.authzen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ResourceIdTemplateTest {

  /**
   * Scenarios TPL-01..TPL-12 from the spec. A literal {@code -} in cluster/name column means "absent" (null).
   */
  @ParameterizedTest(name = "{0}: {1} + {2}/{3}/{4} -> {5}")
  @CsvSource(delimiter = '|', value = {
      "TPL-01 | {cluster}/{name}              | topic             | local | orders   | local/orders",
      "TPL-02 | {cluster}/{name}              | cluster           | local | -        | local",
      "TPL-03 | {cluster}/{name}              | applicationconfig | -     | -        | applicationconfig",
      "TPL-04 | {cluster}/{name}              | consumer          | local | g/       | local/g/",
      "TPL-05 | {cluster}/{name}              | schema            | local | :a/      | local/:a/",
      "TPL-06 | {type}:{cluster}              | topic             | local | orders   | topic:local",
      "TPL-07 | {type}:{cluster}              | applicationconfig | -     | -        | applicationconfig",
      "TPL-08 | {type}:{cluster}/{name}       | connector         | local | con/c1   | connector:local/con/c1",
      "TPL-09 | {type}:{cluster}/{name}       | clusterconfig     | local | -        | clusterconfig:local",
      "TPL-10 | {type}:{cluster}/{name}       | applicationconfig | -     | -        | applicationconfig",
      "TPL-11 | {name}@{cluster}              | ksql              | local | -        | local",
      "TPL-12 | kafka:{cluster}:{type}:{name} | ksql              | local | -        | kafka:local:ksql",
  })
  void shouldRenderTemplate(String id, String template, String type, String cluster, String name, String expected) {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse(template);

    assertThat(parsed.render(type, absentToNull(cluster), absentToNull(name))).as(id).isEqualTo(expected);
  }

  @Test
  void shouldTreatEmptyValueAsAbsent() {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse("{cluster}/{name}");

    assertThat(parsed.render("cluster", "local", "")).isEqualTo("local");
    assertThat(parsed.render("cluster", "", "")).isEqualTo("cluster");
  }

  @Test
  void shouldInsertValuesVerbatimWithoutTrimOrEscape() {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse("{cluster}/{name}");

    assertThat(parsed.render("topic", " local ", " a b/{c}%20 ")).isEqualTo(" local / a b/{c}%20 ");
  }

  @Test
  void shouldDropFirstCharOfFollowingLiteralWhenNoLiteralPrecedesAbsentPlaceholder() {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse("{cluster}{name}-x");

    assertThat(parsed.render("topic", null, null)).isEqualTo("x");
    assertThat(parsed.render("topic", "local", null)).isEqualTo("localx");
    assertThat(parsed.render("topic", null, "orders")).isEqualTo("orders-x");
  }

  @Test
  void shouldReturnTypeWhenRenderedResultIsEmpty() {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse("{cluster}");

    assertThat(parsed.render("applicationconfig", null, null)).isEqualTo("applicationconfig");
  }

  @Test
  void shouldRenderRepeatedPlaceholders() {
    ResourceIdTemplate parsed = ResourceIdTemplate.parse("{type}/{type}");

    assertThat(parsed.render("topic", null, null)).isEqualTo("topic/topic");
  }

  @Test
  void shouldKeepOriginalTemplateInToString() {
    assertThat(ResourceIdTemplate.parse("{cluster}/{name}")).hasToString("{cluster}/{name}");
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = {" ", "\t\n"})
  void shouldRejectBlankTemplate(String template) {
    assertThatThrownBy(() -> ResourceIdTemplate.parse(template))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("must not be blank");
  }

  @ParameterizedTest
  @ValueSource(strings = {"static", "kafka:cluster:name", "/"})
  void shouldRejectTemplateWithoutPlaceholder(String template) {
    assertThatThrownBy(() -> ResourceIdTemplate.parse(template))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("at least one placeholder");
  }

  @Test
  void shouldRejectUnknownPlaceholder() {
    assertThatThrownBy(() -> ResourceIdTemplate.parse("{cluster}/{foo}"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown placeholder {foo}");
  }

  @Test
  void shouldRejectEmptyPlaceholder() {
    assertThatThrownBy(() -> ResourceIdTemplate.parse("{cluster}/{}"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown placeholder {}");
  }

  @Test
  void shouldRejectPlaceholderNamesWithDifferentCase() {
    assertThatThrownBy(() -> ResourceIdTemplate.parse("{Cluster}"))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unknown placeholder {Cluster}");
  }

  @ParameterizedTest
  @ValueSource(strings = {"{cluster", "{cluster}/{name", "{", "a{"})
  void shouldRejectUnclosedBrace(String template) {
    assertThatThrownBy(() -> ResourceIdTemplate.parse(template))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("unbalanced");
  }

  @ParameterizedTest
  @ValueSource(strings = {"{{cluster}}", "{cluster{name}}", "{cluster/{name}"})
  void shouldRejectNestedBraces(String template) {
    assertThatThrownBy(() -> ResourceIdTemplate.parse(template))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("nested");
  }

  @ParameterizedTest
  @ValueSource(strings = {"cluster}", "{cluster}/name}", "}{cluster}"})
  void shouldRejectStrayClosingBrace(String template) {
    assertThatThrownBy(() -> ResourceIdTemplate.parse(template))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("stray '}'");
  }

  private static String absentToNull(String value) {
    return "-".equals(value) ? null : value;
  }
}
