import EmailAuthn
import Testing

@Test func buildsAndParsesNames() throws {
    let vectors = try Vectors()
    let project = vectors.string("names", "project")
    let user = vectors.string("names", "user")
    let session = vectors.string("names", "session")

    #expect(userName(project: project, user: user) == vectors.string("names", "userName"))
    #expect(
        sessionName(project: project, user: user, session: session) == vectors.string("names", "sessionName"))

    let parsedUser = try #require(parseUserName(vectors.string("names", "userName")))
    #expect(parsedUser.project == project)
    #expect(parsedUser.user == user)
    let parsedSession = try #require(parseSessionName(vectors.string("names", "sessionName")))
    #expect(parsedSession.project == project)
    #expect(parsedSession.user == user)
    #expect(parsedSession.session == session)
}

@Test func refusesWhatTheServerRefuses() throws {
    let vectors = try Vectors()
    let userNames = vectors.strings("names", "invalidUserNames")
    let sessionNames = vectors.strings("names", "invalidSessionNames")
    #expect(!userNames.isEmpty)
    #expect(!sessionNames.isEmpty)
    for name in userNames {
        #expect(parseUserName(name) == nil, "\(name)")
    }
    for name in sessionNames {
        #expect(parseSessionName(name) == nil, "\(name)")
    }
}
