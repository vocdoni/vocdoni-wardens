import { Box, Input, InputGroup } from '@chakra-ui/react'
import { useState } from 'react'
import { LuSearch } from 'react-icons/lu'
import { useNavigate } from 'react-router'

/** Header search: hands the query to the search page, which asks the hub. */
export const GlobalSearch = () => {
  const [query, setQuery] = useState('')
  const navigate = useNavigate()

  const submit = () => {
    const q = query.trim()
    if (!q) return
    navigate(`/search?q=${encodeURIComponent(q)}`)
    setQuery('')
  }

  return (
    <InputGroup
      startElement={
        <Box color='fg.muted' display='flex' aria-hidden>
          <LuSearch />
        </Box>
      }
      w={{ base: 'full', xl: '260px', '2xl': '340px' }}
      minW={0}
    >
      <Input
        size='sm'
        type='search'
        placeholder='Election id, or id/receipt digest'
        value={query}
        aria-label='Search this hub'
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') submit()
        }}
      />
    </InputGroup>
  )
}
