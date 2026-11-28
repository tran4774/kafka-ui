package io.kafbat.ui.service.rbac.authzen;

import jakarta.annotation.Nullable;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Parsed form of {@code rbac.authzen.resource-id-template}. The template is a mix of literal text and the
 * placeholders {@code {type}}, {@code {cluster}} and {@code {name}}.
 *
 * <p>Rendering inserts values verbatim. A placeholder without a value (null or empty) is dropped together with the
 * separator that goes with it: the last character of the literal immediately before it, or, when there is no such
 * non-empty literal, the first character of the literal immediately after it. If nothing is left, the resource type
 * is used as the id.
 */
public final class ResourceIdTemplate {

  private enum Placeholder {
    TYPE("type"),
    CLUSTER("cluster"),
    NAME("name");

    private final String key;

    Placeholder(String key) {
      this.key = key;
    }

    static @Nullable Placeholder byKey(String key) {
      for (Placeholder placeholder : values()) {
        if (placeholder.key.equals(key)) {
          return placeholder;
        }
      }
      return null;
    }
  }

  /**
   * Either a literal ({@code placeholder == null}) or a placeholder ({@code literal == null}).
   */
  private record Token(@Nullable String literal, @Nullable Placeholder placeholder) {

    static Token literal(String text) {
      return new Token(text, null);
    }

    static Token placeholder(Placeholder placeholder) {
      return new Token(null, placeholder);
    }

    boolean isLiteral() {
      return placeholder == null;
    }
  }

  private final String template;
  private final List<Token> tokens;

  private ResourceIdTemplate(String template, List<Token> tokens) {
    this.template = template;
    this.tokens = List.copyOf(tokens);
  }

  /**
   * Parses and validates a template.
   *
   * @throws IllegalArgumentException if the template is blank, has no placeholder, has an unknown placeholder or
   *                                  has unbalanced, nested or stray braces
   */
  public static ResourceIdTemplate parse(@Nullable String template) {
    if (template == null || template.isBlank()) {
      throw new IllegalArgumentException("resource id template must not be blank");
    }
    List<Token> tokens = new ArrayList<>();
    StringBuilder literal = new StringBuilder();
    int placeholders = 0;
    int i = 0;
    while (i < template.length()) {
      char c = template.charAt(i);
      if (c == '{') {
        int end = findPlaceholderEnd(template, i);
        String key = template.substring(i + 1, end);
        Placeholder placeholder = Placeholder.byKey(key);
        if (placeholder == null) {
          throw new IllegalArgumentException(
              "resource id template '%s' has unknown placeholder {%s}; supported: {type}, {cluster}, {name}"
                  .formatted(template, key));
        }
        if (!literal.isEmpty()) {
          tokens.add(Token.literal(literal.toString()));
          literal.setLength(0);
        }
        tokens.add(Token.placeholder(placeholder));
        placeholders++;
        i = end + 1;
      } else if (c == '}') {
        throw new IllegalArgumentException(
            "resource id template '%s' has a stray '}' at position %d".formatted(template, i));
      } else {
        literal.append(c);
        i++;
      }
    }
    if (!literal.isEmpty()) {
      tokens.add(Token.literal(literal.toString()));
    }
    if (placeholders == 0) {
      throw new IllegalArgumentException(
          "resource id template '%s' must contain at least one placeholder: {type}, {cluster} or {name}"
              .formatted(template));
    }
    return new ResourceIdTemplate(template, tokens);
  }

  /**
   * Returns the index of the closing brace of the placeholder that opens at {@code start}.
   */
  private static int findPlaceholderEnd(String template, int start) {
    for (int j = start + 1; j < template.length(); j++) {
      char c = template.charAt(j);
      if (c == '}') {
        return j;
      }
      if (c == '{') {
        throw new IllegalArgumentException(
            "resource id template '%s' has nested '{' at position %d".formatted(template, j));
      }
    }
    throw new IllegalArgumentException(
        "resource id template '%s' has unbalanced braces: '{' at position %d is never closed"
            .formatted(template, start));
  }

  /**
   * Renders the resource id.
   *
   * @param type    resource type, e.g. {@code topic}
   * @param cluster cluster name, or null/empty when the check is not cluster scoped
   * @param name    canonical resource name, or null/empty when the check is not about a named resource
   */
  public String render(String type, @Nullable String cluster, @Nullable String name) {
    Objects.requireNonNull(type, "type");
    int size = tokens.size();
    String[] parts = new String[size];
    for (int i = 0; i < size; i++) {
      Token token = tokens.get(i);
      parts[i] = token.isLiteral() ? token.literal() : valueOf(token.placeholder(), type, cluster, name);
    }
    for (int i = 0; i < size; i++) {
      if (tokens.get(i).isLiteral() || !parts[i].isEmpty()) {
        continue;
      }
      // drop the separator of the empty placeholder: the end of the literal before it, else the start of the one after
      if (isNonEmptyLiteral(i - 1, parts)) {
        parts[i - 1] = parts[i - 1].substring(0, parts[i - 1].length() - 1);
      } else if (isNonEmptyLiteral(i + 1, parts)) {
        parts[i + 1] = parts[i + 1].substring(1);
      }
    }
    String id = String.join("", parts);
    return id.isEmpty() ? type : id;
  }

  private boolean isNonEmptyLiteral(int index, String[] parts) {
    return index >= 0 && index < parts.length && tokens.get(index).isLiteral() && !parts[index].isEmpty();
  }

  private static String valueOf(Placeholder placeholder, String type, @Nullable String cluster,
                                @Nullable String name) {
    String value = switch (placeholder) {
      case TYPE -> type;
      case CLUSTER -> cluster;
      case NAME -> name;
    };
    return value == null ? "" : value;
  }

  @Override
  public String toString() {
    return template;
  }
}
