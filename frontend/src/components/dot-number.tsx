// 5x7 dot-matrix glyphs, one string per row ('1' = lit dot).
const GLYPHS: Record<string, string[]> = {
  '0': ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  '1': ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  '2': ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
  '3': ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  '4': ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  '5': ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  '6': ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
  '7': ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  '8': ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  '9': ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
  '%': ['11001', '11010', '00010', '00100', '01000', '01011', '10011'],
  '/': ['00001', '00010', '00010', '00100', '01000', '01000', '10000'],
  '.': ['00000', '00000', '00000', '00000', '00000', '01100', '01100'],
  '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
  ' ': ['00000', '00000', '00000', '00000', '00000', '00000', '00000'],
};

/** Dot-matrix numerals (digits, %, /, ., -). Unknown characters render blank; a "/total" part is dimmed. */
export function DotNumber({ value, size = 34, dim = false, label }: { value: string | number; size?: number; dim?: boolean; label?: string }) {
  const text = String(value);
  const pitch = size / 7;
  const radius = pitch * 0.42;
  const glyphWidth = 6 * pitch;
  const slash = text.indexOf('/');
  const dots: React.ReactNode[] = [];
  [...text].forEach((char, index) => {
    const rows = GLYPHS[char] ?? GLYPHS[' '];
    rows.forEach((row, y) => [...row].forEach((bit, x) => {
      if (bit === '1' || dim) dots.push(<circle key={`${index}-${x}-${y}`} className={bit !== '1' ? 'off' : slash > 0 && index >= slash ? 'rest' : undefined} cx={index * glyphWidth + x * pitch + pitch / 2} cy={y * pitch + pitch / 2} r={radius}/>);
    }));
  });
  return <svg className="dot-number" role="img" aria-label={label ?? text} width={text.length * glyphWidth - pitch} height={size} viewBox={`0 0 ${text.length * glyphWidth - pitch} ${size}`}>{dots}</svg>;
}
