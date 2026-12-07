import type { JSX } from 'react'

export function BrandMark({ size = 26 }: { size?: number }): JSX.Element {
  return (
    <img
      src="/vulnfrog-mark.png"
      alt="Vulnfrog"
      width={size}
      height={size}
      draggable={false}
      className="shrink-0 object-contain select-none"
      style={{ width: size, height: size }}
    />
  )
}
