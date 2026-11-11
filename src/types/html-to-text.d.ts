// Ambient types for html-to-text@10.0.1, which ships no .d.ts. Only the surface the bridge uses.
declare module 'html-to-text' {
  export interface DomNode {
    type: string;
    name?: string;
    data?: string;
    attribs?: Record<string, string>;
    children?: DomNode[];
    parent?: DomNode | null;
    [key: string]: unknown;
  }

  export interface BlockTextBuilder {
    options: HtmlToTextOptions & { formatters: Record<string, FormatCallback> };
    picker: { pick1(elem: DomNode): TagDefinition };
    metadata?: unknown;
    addInline(str: string, options?: { noWordTransform?: boolean }): void;
    addLineBreak(): void;
    openBlock(options?: { leadingLineBreaks?: number; reservedLineLength?: number; isPre?: boolean }): void;
    closeBlock(options?: { trailingLineBreaks?: number; blockTransform?: (s: string) => string }): void;
    pushWordTransform(fn: (s: string) => string): void;
    popWordTransform(): void;
  }

  export type RecursiveCallback = (nodes: DomNode[] | undefined, builder: BlockTextBuilder) => void;

  export type FormatOptions = Record<string, unknown>;

  export type FormatCallback = (elem: DomNode, walk: RecursiveCallback, builder: BlockTextBuilder, formatOptions: FormatOptions) => void;

  export interface TagDefinition {
    selector?: string;
    format?: string;
    options?: FormatOptions;
  }

  export interface HtmlToTextOptions {
    baseElements?: { selectors?: string[]; orderBy?: 'selectors' | 'occurrence'; returnDomByDefault?: boolean };
    decodeEntities?: boolean;
    encodeCharacters?: Record<string, string | false>;
    formatters?: Record<string, FormatCallback>;
    limits?: { ellipsis?: string; maxBaseElements?: number; maxChildNodes?: number; maxDepth?: number; maxInputLength?: number };
    longWordSplit?: { wrapCharacters?: string[]; forceWrapOnLimit?: boolean };
    preserveNewlines?: boolean;
    selectors?: (TagDefinition & { selector: string })[];
    whitespaceCharacters?: string;
    wordwrap?: number | false | null;
  }

  export function convert(html: string, options?: HtmlToTextOptions, metadata?: unknown): string;
  export function compile(options?: HtmlToTextOptions): (html: string, metadata?: unknown) => string;
  export { convert as htmlToText };
}
