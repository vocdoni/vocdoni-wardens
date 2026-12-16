import { Button, Flex, Grid, Input, Link, Stack, Text } from '@chakra-ui/react'
import { parseSearchQuery } from '@vocdoni/wardens-sdk'
import { useEffect, useState } from 'react'
import { LuSearch } from 'react-icons/lu'
import { Link as RouterLink, useSearchParams } from 'react-router'
import { useSearch } from '~api/hooks'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'

const SearchPage = () => {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const [draft, setDraft] = useState(q)
  useEffect(() => setDraft(q), [q])
  const canonical = parseSearchQuery(q)
  const search = useSearch(q)
  const hits = search.data?.hits

  const submit = () => setParams(draft.trim() ? { q: draft.trim() } : {})

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='Search'
        subtitle='Find an election by its id, or a ballot by its election id and receipt digest.'
      />

      <Flex gap={2} as='form' role='search' onSubmit={(e) => (e.preventDefault(), submit())}>
        <Input
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          aria-label='Search query'
          placeholder='<election id>   or   <election id>/<receipt digest>'
          fontFamily='mono'
        />
        <Button type='submit'>
          <LuSearch /> Search
        </Button>
      </Flex>

      {q && canonical === null ? (
        <EmptyState
          title='That is not something this hub can look up'
          hint='Enter an election id (64 hexadecimal characters), or an election id and a receipt digest separated by a slash. Hubs do not search by voter, by a digest alone or by part of an id.'
        />
      ) : !q ? (
        <EmptyState icon={LuSearch} title='Paste an id to look it up' hint='A receipt file holds both the election id and the digest.' />
      ) : (
        <PageSection title='Results' right={<HubReported />}>
          {search.isError ? (
            <QueryError error={search.error} onRetry={() => void search.refetch()} />
          ) : !hits ? (
            <Text color='fg.muted' aria-busy='true'>
              Searching…
            </Text>
          ) : hits.length === 0 ? (
            <EmptyState
              py={6}
              title='Nothing on this hub matches'
              hint='The election or ballot may be on another hub: check the hub menu in the header.'
            />
          ) : (
            <Stack as='ul' gap={3} listStyleType='none' m={0} p={0} aria-label='Search results'>
              {hits.map((hit) => (
                <Flex
                  as='li'
                  key={`${hit.type}-${hit.electionId}-${hit.type === 'ballot' ? hit.pkgDigest : ''}`}
                  direction='column'
                  gap={1}
                  border='1px solid'
                  borderColor='border'
                  borderRadius='sm'
                  p={4}
                  data-testid='search-hit'
                  data-type={hit.type}
                >
                  <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide'>
                    {hit.type === 'election' ? 'Election' : 'Ballot'}
                  </Text>
                  {hit.type === 'election' ? (
                    <HashDisplay value={hit.electionId} full to={`/elections/${hit.electionId}`} copyLabel='Election id' fontSize='sm' />
                  ) : (
                    <>
                      <HashDisplay
                        value={hit.pkgDigest}
                        full
                        to={`/elections/${hit.electionId}/ballots/${hit.pkgDigest}`}
                        copyLabel='Package digest'
                        fontSize='sm'
                      />
                      <Text fontSize='sm' color='fg.muted'>
                        in{' '}
                        <Link asChild variant='plain'>
                          <RouterLink to={`/elections/${hit.electionId}`}>election {hit.electionId.slice(0, 12)}…</RouterLink>
                        </Link>
                      </Text>
                    </>
                  )}
                </Flex>
              ))}
            </Stack>
          )}
        </PageSection>
      )}
    </Grid>
  )
}

export default SearchPage
