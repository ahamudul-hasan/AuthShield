import type { ReactNode } from 'react'
import { SkeletonRows } from './Skeleton'

export interface ColumnDef<T> {
  key: string
  header: string
  align?: 'left' | 'right'
  className?: string
  render: (row: T) => ReactNode
}

interface TableProps<T> {
  columns: ColumnDef<T>[]
  rows: T[]
  getRowKey: (row: T) => string | number
  loading?: boolean
  emptyMessage?: string
  dense?: boolean
  onRowClick?: (row: T) => void
  selectedKey?: string | number | null
  highlightedKeys?: Set<string | number>
  caption?: string
  className?: string
}

export function Table<T>({
  columns,
  rows,
  getRowKey,
  loading = false,
  emptyMessage = 'No records match your current view.',
  dense = false,
  onRowClick,
  selectedKey = null,
  highlightedKeys,
  caption,
  className = '',
}: TableProps<T>) {
  const cellPad = dense ? 'px-3 py-2' : 'px-4 py-2.5'
  const showSkeleton = loading && rows.length === 0

  return (
    <div className={`overflow-hidden rounded-[10px] border border-line bg-surface ${className}`}>
      <div className="overflow-x-auto">
        <table className="min-w-full border-collapse text-left text-[13px]">
          {caption && <caption className="sr-only">{caption}</caption>}
          <thead className="border-b border-line bg-surface-subtle/70 text-[12px] font-medium text-muted">
            <tr>
              {columns.map((column) => (
                <th
                  key={column.key}
                  scope="col"
                  className={`${cellPad} whitespace-nowrap ${
                    column.align === 'right' ? 'text-right' : 'text-left'
                  } ${column.className ?? ''}`}
                >
                  {column.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-line text-fg">
            {showSkeleton ? (
              <tr>
                <td colSpan={columns.length} className="p-0">
                  <SkeletonRows rows={5} columns={Math.min(columns.length, 6)} />
                </td>
              </tr>
            ) : rows.length === 0 ? (
              <tr>
                <td
                  colSpan={columns.length}
                  className="px-4 py-10 text-center text-[13px] text-muted"
                >
                  {emptyMessage}
                </td>
              </tr>
            ) : (
              rows.map((row) => {
                const key = getRowKey(row)
                const isSelected = selectedKey !== null && selectedKey === key
                const isHighlighted = highlightedKeys?.has(key) ?? false

                return (
                  <tr
                    key={key}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    onKeyDown={
                      onRowClick
                        ? (e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault()
                              onRowClick(row)
                            }
                          }
                        : undefined
                    }
                    tabIndex={onRowClick ? 0 : undefined}
                    aria-selected={onRowClick ? isSelected : undefined}
                    className={`transition-colors duration-150 ease-out ${
                      onRowClick ? 'cursor-pointer focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-accent' : ''
                    } ${
                      isSelected
                        ? 'bg-accent-soft/80'
                        : 'hover:bg-surface-subtle/60'
                    } ${isHighlighted ? 'animate-row-highlight' : ''}`}
                  >
                    {columns.map((column) => (
                      <td
                        key={column.key}
                        className={`${cellPad} whitespace-nowrap tabular-nums ${
                          column.align === 'right' ? 'text-right' : 'text-left'
                        } ${column.className ?? ''}`}
                      >
                        {column.render(row)}
                      </td>
                    ))}
                  </tr>
                )
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
